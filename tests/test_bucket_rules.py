import json

import pytest

from scanner.bucket_rules import audit_bucket, hardening, load_buckets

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
        ({"public_access_block": dict.fromkeys(BPA, "true")}, "HIGH"),
        ({"public_access_block": dict.fromkeys(BPA, False)}, "HIGH"),
        ({"public_access_block": None, "tags": PUBLIC}, "LOW"),
    ],
)
def test_block_public_access(overrides, severity):
    bucket = build(**overrides)
    assert found(bucket, "block-public-access") == [("block-public-access", severity)]
    assert ("ACLs" in audit_bucket(bucket)[0]["recommendation"]) == (severity == "HIGH")


@pytest.mark.parametrize(
    "encryption, tags, severity",
    [
        (None, {}, "HIGH"),
        ({"type": "nope"}, PUBLIC, "MEDIUM"),
        ({"type": "SSE-S3"}, {}, "MEDIUM"),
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
        {"ArnLike": {"aws:SourceArn": "arn:aws:cloudfront::*"}},
        {"StringNotEquals": {"aws:SourceArn": "arn:aws:cloudfront::123456789012:distribution/DEMO"}},
    ],
)
def test_public_principal_weak_condition(condition):
    bucket = build(tls(), GRANT, allow({"AWS": "*"}, condition))
    assert found(bucket, "public-principal") == [("public-principal", "HIGH")]


def test_public_principal_source_arn_names_service():
    condition = {"ArnLike": {"aws:SourceArn": "arn:aws:cloudfront::123456789012:distribution/DEMO"}}
    [finding] = audit_bucket(build(tls(), GRANT, allow(condition=condition, Sid="DemoCdn")))
    assert finding["severity"] == "MEDIUM"
    assert "DemoCdn" in finding["message"] and "aws:SourceArn" in finding["message"]
    assert "cloudfront.amazonaws.com" in finding["recommendation"]


@pytest.mark.parametrize(
    "statement",
    [allow(), {"Effect": "Allow", "NotPrincipal": {"AWS": ROLE}, "Action": "s3:*"}],
)
def test_public_principal_unconditional_sorts_first(statement):
    partial = dict.fromkeys(BPA, True) | {"RestrictPublicBuckets": False}
    findings = audit_bucket(build(tls(), GRANT, statement, public_access_block=partial))
    assert [f["severity"] for f in findings] == ["CRITICAL", "HIGH"]
    assert "Block Public Access is not enabled" in findings[0]["message"]


@pytest.mark.parametrize(
    "action, severity",
    [("s3:GetObject", "LOW"), (["s3:GetObject", "s3:PutObject"], "CRITICAL"), ("s3:*", "CRITICAL")],
)
def test_public_principal_not_sensitive(action, severity):
    bucket = build(tls(), GRANT, allow() | {"Action": action}, tags=PUBLIC, public_access_block=None)
    assert found(bucket, "public-principal") == [("public-principal", severity)]


def test_public_principal_limited_by_block_public_access():
    statements = (tls(), GRANT, allow() | {"Action": "s3:*"})
    assert found(build(*statements), "public-principal") == [("public-principal", "HIGH")]
    assert found(build(*statements, tags=PUBLIC), "public-principal") == [("public-principal", "MEDIUM")]


def test_findings_order_and_reasons():
    bucket = build(public_access_block=None, cloudfront_origin=True, policy=None, encryption={"type": "SSE-S3"})
    findings = audit_bucket(bucket)
    assert [f["rule"] for f in findings] == [
        "sensitive-cloudfront",
        "block-public-access",
        "missing-policy",
        "encryption",
    ]
    assert all(f["why"] for f in findings)


def test_hardening_advice():
    advice = hardening(build(tls(), GRANT, allow()))
    assert "except for demo-app and an EmergencyAdministrator role" in advice
    assert hardening(build(policy=None)).startswith("First identify the roles that need access")
    assert hardening(build(tags=PUBLIC)).startswith("Not needed")


def test_hardening_exempts_services():
    cdn = allow({"Service": "cloudfront.amazonaws.com"})
    advice = hardening(build(tls(), allow({"Service": "logging.s3.amazonaws.com"})))
    assert "except for logging.s3.amazonaws.com and an EmergencyAdministrator role" in advice
    assert "aws:SourceArn" in advice
    assert "cloudfront" not in hardening(build(tls(), GRANT, cdn))


EMERGENCY = "arn:aws:iam::123456789012:role/EmergencyAdministrator"


def deny_except(*arns, operator="StringNotEquals", **overrides):
    return tls(Condition={operator: {"aws:PrincipalArn": list(arns)}}, **overrides)


def test_hardening_already_in_place():
    bucket = build(tls(), GRANT, deny_except(ROLE, EMERGENCY))
    assert audit_bucket(bucket) == []
    assert hardening(bucket) == (
        "Already in place: all access is denied except for EmergencyAdministrator, demo-app."
    )
    advice = hardening(build(tls(), GRANT, deny_except(ROLE, operator="ArnNotLike")))
    assert "Already in place" in advice and "Add an EmergencyAdministrator role" in advice


def test_hardening_in_place_with_service():
    distribution = "arn:aws:cloudfront::123456789012:distribution/DEMO"
    exceptions = {"aws:PrincipalArn": [EMERGENCY], "aws:SourceArn": distribution}
    bucket = build(tls(Condition={"StringNotEquals": exceptions}))
    assert hardening(bucket) == (
        "Already in place: all access is denied except for DEMO, EmergencyAdministrator."
    )


@pytest.mark.parametrize(
    "statement",
    [
        deny_except(ROLE, Resource=f"{ARN}/*"),
        deny_except(ROLE, Action="s3:GetObject"),
        deny_except(ROLE, Effect="Allow"),
        deny_except(ROLE, operator="StringEquals"),
        deny_except("*"),
        tls(),
    ],
)
def test_hardening_deny_is_incomplete(statement):
    assert hardening(build(GRANT, statement)).startswith("Deny all access")


def test_service_principal_is_not_public():
    statement = allow({"Service": "cloudfront.amazonaws.com"})
    assert audit_bucket(build(tls(), GRANT, statement)) == []


@pytest.mark.parametrize(
    "principals, severity",
    [
        (None, "LOW"),
        ([], "LOW"),
        (["*"], "HIGH"),
        (["arn:aws:iam::123456789012:root"], "MEDIUM"),
        (["123456789012"], "MEDIUM"),
        ([ROLE, OTHER], "MEDIUM"),
    ],
)
def test_kms_access(principals, severity):
    bucket = build(key_policy_decrypt_principals=principals)
    assert found(bucket, "kms-access") == [("kms-access", severity)]


@pytest.mark.parametrize(
    "overrides, severity",
    [
        ({"public_access_block": None}, "CRITICAL"),
        ({"public_access_block": None, "tags": PUBLIC}, "MEDIUM"),
        ({"cloudfront_origin": True}, "CRITICAL"),
        ({}, "HIGH"),
    ],
)
def test_kms_open_to_everyone(overrides, severity):
    bucket = build(tls(), GRANT, allow(), key_policy_decrypt_principals=["*"], **overrides)
    assert found(bucket, "kms-access") == [("kms-access", severity)]


def test_kms_open_but_no_public_policy():
    bucket = build(key_policy_decrypt_principals=["*"], public_access_block=None)
    assert found(bucket, "kms-access") == [("kms-access", "HIGH")]


def test_kms_access_skipped_without_kms():
    bucket = build(encryption={"type": "SSE-S3"}, key_policy_decrypt_principals=[])
    assert found(bucket, "kms-access") == []


def test_name_only_bucket_is_not_safe():
    assert found({"name": NAME}, "block-public-access", "encryption", "missing-policy") == [
        ("block-public-access", "HIGH"),
        ("missing-policy", "HIGH"),
        ("encryption", "HIGH"),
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
