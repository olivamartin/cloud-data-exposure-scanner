import json

import pytest

from scanner.bucket_rules import audit_bucket, load_buckets

NAME = "demo-bucket"
ARN = f"arn:aws:s3:::{NAME}"
ROLE = "arn:aws:iam::123456789012:role/demo-app"
OTHER = "arn:aws:iam::123456789012:role/demo-other"
KEY_ARN = "arn:aws:kms:us-east-1:123456789012:alias/aws/s3"
BPA = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def tls(**overrides):
    statement = {
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": [ARN, f"{ARN}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }
    return statement | overrides


def allow(principal="*", condition=None, **extra):
    statement = {"Effect": "Allow", "Principal": principal, "Action": "s3:GetObject", **extra}
    statement["Resource"] = f"{ARN}/*"
    if condition:
        statement["Condition"] = condition
    return statement


GRANT = allow({"AWS": ROLE})


def build(*statements, **overrides):
    bucket = {
        "name": NAME,
        "tags": {"sensitive": "true"},
        "public_access_block": dict.fromkeys(BPA, True),
        "policy": {"Version": "2012-10-17", "Statement": [*(statements or [tls(), GRANT])]},
        "encryption": {"type": "SSE-KMS", "key_id": "alias/demo"},
        "cloudfront_origin": False,
        "key_policy_decrypt_principals": [ROLE],
    }
    return bucket | overrides


def found(bucket, *rules):
    return [(f["rule"], f["severity"]) for f in audit_bucket(bucket) if f["rule"] in rules]


PUBLIC = {"sensitive": "False"}


def test_compliant_bucket_is_ok():
    assert audit_bucket(build()) == []


@pytest.mark.parametrize(
    "overrides, severity",
    [
        ({"public_access_block": dict.fromkeys(BPA, True) | {BPA[0]: False}}, "HIGH"),
        ({"public_access_block": dict.fromkeys(BPA, "true")}, "CRITICAL"),
        ({"public_access_block": dict.fromkeys(BPA, False)}, "CRITICAL"),
        ({"public_access_block": None, "tags": PUBLIC}, "MEDIUM"),
    ],
)
def test_block_public_access(overrides, severity):
    bucket = build(**overrides)
    assert found(bucket, "block-public-access") == [("block-public-access", severity)]
    assert ("ACLs" in audit_bucket(bucket)[0]["recommendation"]) == (severity == "CRITICAL")


@pytest.mark.parametrize(
    "encryption, tags, severity",
    [
        (None, {}, "HIGH"),
        ({"type": "nope"}, PUBLIC, "MEDIUM"),
        ({"type": "SSE-S3"}, {}, "HIGH"),
        ({"type": "SSE-S3"}, PUBLIC, None),
        ({"type": "DSSE-KMS", "key_id": "alias/demo"}, {}, None),
        ({"type": "SSE-KMS"}, {}, "MEDIUM"),
        ({"type": "SSE-KMS", "key_id": "alias/aws/s3"}, {}, "MEDIUM"),
        ({"type": "SSE-KMS", "key_id": KEY_ARN}, {}, "MEDIUM"),
    ],
)
def test_encryption(encryption, tags, severity):
    expected = [("encryption", severity)] if severity else []
    assert found(build(encryption=encryption, tags=tags), "encryption") == expected


@pytest.mark.parametrize("policy", [None, {}, {"Statement": []}, "not-a-policy"])
def test_missing_policy(policy):
    bucket = build(policy=policy)
    assert found(bucket, "missing-policy", "tls") == [("missing-policy", "HIGH")]
    assert any("plain HTTP" in f["message"] for f in audit_bucket(bucket))
    assert found(bucket | {"tags": PUBLIC}, "missing-policy") == [("missing-policy", "MEDIUM")]


@pytest.mark.parametrize(
    "statements",
    [
        [tls(Condition={"Bool": {"AWS:securetransport": False}})],
        [tls(Condition={"BoolIfExists": {"aws:SecureTransport": ["false"]}})],
        [tls(Principal={"AWS": ["*"]}, Action=["S3:*"], Resource="*")],
        [tls(Resource=f"{ARN}*")],
        [tls(Resource=ARN), tls(Resource=f"{ARN}/*")],
    ],
)
def test_tls_enforced(statements):
    assert audit_bucket(build(*statements, GRANT)) == []


def test_single_dict_statement():
    bucket = build(policy={"Statement": tls()})
    assert found(bucket, "tls", "missing-policy") == []


@pytest.mark.parametrize(
    "statement",
    [
        tls(Condition={"Bool": {"aws:SecureTransport": "false", "aws:PrincipalIsAWSService": "false"}}),
        tls(Condition=tls()["Condition"] | {"StringEquals": {"aws:SourceVpc": "vpc-demo"}}),
        tls(Condition={"Bool": {"aws:SecureTransport": ["false", "true"]}}),
        tls(Principal={"AWS": ROLE}),
        tls(Action="s3:GetObject"),
        tls(Resource="arn:aws:s3:::demo-elsewhere/*"),
    ],
)
def test_tls_not_enforced(statement):
    assert found(build(statement), "tls") == [("tls", "HIGH")]
    assert found(build(statement, tags=PUBLIC), "tls") == [("tls", "MEDIUM")]


@pytest.mark.parametrize(
    "resource, severity, message",
    [
        (ARN, "HIGH", "not for all of its objects"),
        (f"{ARN}/*", "LOW", "not for the bucket itself"),
        ([ARN, f"{ARN}/public/*"], "HIGH", "not for all of its objects"),
    ],
)
def test_tls_partial_coverage(resource, severity, message):
    [finding] = audit_bucket(build(tls(Resource=resource), GRANT))
    assert (finding["rule"], finding["severity"]) == ("tls", severity)
    assert message in finding["message"]


@pytest.mark.parametrize(
    "statement, advice",
    [
        (tls(Condition={"Bool": {"aws:SecureTransport": "true"}}), "from true to false"),
        (allow({"AWS": ROLE}, {"Bool": {"aws:SecureTransport": False}}), "from false to true"),
    ],
)
def test_tls_inverted(statement, advice):
    assert found(build(statement), "tls", "tls-inverted") == [("tls-inverted", "HIGH")]
    assert any(advice in f["recommendation"] for f in audit_bucket(build(statement)))


@pytest.mark.parametrize(
    "condition",
    [
        {"StringEquals": {"aws:PrincipalOrgID": "o-demo"}},
        {"ArnLike": {"AWS:PrincipalArn": [ROLE]}},
        {"StringEquals": {"aws:SourceVpce": "vpce-demo"}, "Bool": {"aws:SecureTransport": "true"}},
    ],
)
def test_public_principal_restricted(condition):
    assert found(build(tls(), GRANT, allow(condition=condition)), "public-principal") == []


@pytest.mark.parametrize(
    "condition",
    [
        {"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-demo"}},
        {"StringNotEquals": {"aws:PrincipalAccount": "123456789012"}},
        {"StringLike": {"aws:PrincipalOrgID": "o-*"}},
        {"StringEquals": {"aws:PrincipalOrgID": []}},
        {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}},
    ],
)
def test_public_principal_weak_condition(condition):
    bucket = build(tls(), GRANT, allow({"AWS": "*"}, condition))
    assert found(bucket, "public-principal") == [("public-principal", "HIGH")]


def test_public_principal_source_arn_names_service():
    condition = {"ArnLike": {"aws:SourceArn": "arn:aws:cloudfront::123456789012:distribution/DEMO"}}
    [finding] = audit_bucket(build(tls(), GRANT, allow(condition=condition, Sid="DemoCdn")))
    assert "DemoCdn" in finding["message"] and "aws:sourcearn" in finding["message"]
    assert "cloudfront.amazonaws.com" in finding["recommendation"]


@pytest.mark.parametrize(
    "statement",
    [allow(), {"Effect": "Allow", "NotPrincipal": {"AWS": ROLE}, "Action": "s3:*"}],
)
def test_public_principal_unconditional_sorts_first(statement):
    partial = dict.fromkeys(BPA, True) | {BPA[0]: False}
    findings = audit_bucket(build(tls(), GRANT, statement, public_access_block=partial))
    assert [f["severity"] for f in findings] == ["CRITICAL", "HIGH"]


def test_service_principal_is_not_public():
    statement = allow({"Service": "cloudfront.amazonaws.com"})
    assert audit_bucket(build(tls(), GRANT, statement)) == []


@pytest.mark.parametrize(
    "principals, severity",
    [
        (None, "LOW"),
        ([], "LOW"),
        (["*"], "CRITICAL"),
        (["arn:aws:iam::123456789012:root"], "MEDIUM"),
        (["123456789012"], "MEDIUM"),
        ([ROLE, OTHER], "MEDIUM"),
    ],
)
def test_kms_access(principals, severity):
    bucket = build(key_policy_decrypt_principals=principals)
    assert found(bucket, "kms-access") == [("kms-access", severity)]


def test_kms_access_skipped_without_kms():
    bucket = build(encryption={"type": "SSE-S3"}, key_policy_decrypt_principals=[])
    assert found(bucket, "kms-access") == []


def test_name_only_bucket_is_not_safe():
    assert found({"name": NAME}, "block-public-access", "encryption", "missing-policy") == [
        ("block-public-access", "CRITICAL"),
        ("encryption", "HIGH"),
        ("missing-policy", "HIGH"),
    ]


def test_malformed_values_do_not_crash():
    junk = dict.fromkeys(build(), 1) | {"name": NAME}
    assert audit_bucket(junk)
    statement = {"Effect": "Allow", "Principal": {"AWS": [{}]}, "Condition": "x", "Resource": 1}
    assert audit_bucket(build(statement, "junk"))


def test_load_buckets(tmp_path):
    path = tmp_path / "demo.json"
    path.write_text(json.dumps({"buckets": [{"name": NAME}]}))
    assert load_buckets(path) == [{"name": NAME}]


@pytest.mark.parametrize(
    "data",
    [[], {}, {"buckets": {}}, {"buckets": ["x"]}, {"buckets": [{}]}, {"buckets": [{"name": ""}]}],
)
def test_load_buckets_rejects_bad_shape(tmp_path, data):
    path = tmp_path / "demo.json"
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="buckets"):
        load_buckets(path)


@pytest.mark.parametrize(
    ("sensitive", "origin", "expected"),
    [("true", True, 1), ("true", False, 0), ("false", True, 0)],
)
def test_sensitive_cloudfront(sensitive, origin, expected):
    bucket = {"name": "demo-cdn", "tags": {"sensitive": sensitive}, "cloudfront_origin": origin}
    assert [f["rule"] for f in audit_bucket(bucket)].count("sensitive-cloudfront") == expected
