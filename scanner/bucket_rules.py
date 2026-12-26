"""Misconfiguration rules for S3 bucket exports. A finding is a plain dict."""

import json
import re
from fnmatch import fnmatchcase

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
BPA_SETTINGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
KMS_TYPES = ("SSE-KMS", "DSSE-KMS")
RESTRICTIVE_OPERATORS = ("stringequals", "stringlike", "arnequals", "arnlike")
RESTRICTIVE_KEYS = (
    "aws:principalorgid",
    "aws:principalaccount",
    "aws:principalarn",
    "aws:sourcevpc",
    "aws:sourcevpce",
)


def load_buckets(path):
    with open(path, encoding="utf-8") as file:
        data = json.load(file)
    buckets = data.get("buckets") if isinstance(data, dict) else None
    if not isinstance(buckets, list):
        raise ValueError('expected a JSON object with a "buckets" list')  # noqa: TRY004 - callers expect ValueError
    for index, bucket in enumerate(buckets):
        name = bucket.get("name") if isinstance(bucket, dict) else None
        if not isinstance(name, str) or not name:
            raise ValueError(f'buckets[{index}] must be an object with a non-empty string "name"')
    return buckets


def audit_bucket(bucket):
    """Return the findings for one bucket, most severe first. An empty list means OK."""
    findings = [
        *_block_public_access(bucket),
        *_encryption(bucket),
        *_transport(bucket),
        *_public_principal(bucket),
        *_kms_access(bucket),
        *_cloudfront(bucket),
    ]
    return sorted(findings, key=lambda f: SEVERITIES.index(f["severity"]))


def _finding(rule, severity, message, recommendation):
    return {"rule": rule, "severity": severity, "message": message, "recommendation": recommendation}


def _dict(value):
    return value if isinstance(value, dict) else {}


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _sensitive(bucket):
    # Only an explicit "false" opts out: a missing tag is not proof of harmless data.
    return str(_dict(bucket.get("tags")).get("sensitive")).lower() != "false"


def _by_sensitivity(bucket):
    return "HIGH" if _sensitive(bucket) else "MEDIUM"


def _statements(bucket):
    return [s for s in _as_list(_dict(bucket.get("policy")).get("Statement")) if isinstance(s, dict)]


def _aws_principals(statement):
    principal = statement.get("Principal")
    values = [principal] if principal == "*" else _as_list(_dict(principal).get("AWS"))
    return [v for v in values if isinstance(v, str)]


def _conditions(statement):
    """Yield (operator, key, values), with operator and key lowercased."""
    for operator, pairs in _dict(statement.get("Condition")).items():
        for key, value in _dict(pairs).items():
            yield operator.lower(), key.lower(), _as_list(value)


def _secure_transport(operator, key, values):
    """Return "true" or "false" for a Bool test on aws:SecureTransport, else None."""
    if operator not in ("bool", "boolifexists") or key != "aws:securetransport":
        return None
    found = {str(v).lower() for v in values}
    return found.pop() if len(found) == 1 else None


def _block_public_access(bucket):
    block = _dict(bucket.get("public_access_block"))
    off = [name for name in BPA_SETTINGS if block.get(name) is not True]
    message = f"Block Public Access settings not enabled: {', '.join(off)}."
    fix = "Enable all four Block Public Access settings on the bucket."
    if _sensitive(bucket) and len(off) == len(BPA_SETTINGS):
        # The export has no ACLs, so public exposure can be neither confirmed nor ruled out.
        yield _finding(
            "block-public-access",
            "CRITICAL",
            f"{message} Nothing prevents public access to this sensitive bucket.",
            f"Check the bucket and object ACLs now to ensure no data is exposed. {fix}",
        )
    elif off:
        yield _finding("block-public-access", _by_sensitivity(bucket), message, fix)


def _encryption(bucket):
    encryption = _dict(bucket.get("encryption"))
    kind = encryption.get("type")
    fix = "Use SSE-KMS with a customer managed key, and let only the roles that need the files decrypt."
    if kind not in ("SSE-S3", *KMS_TYPES):
        yield _finding(
            "encryption",
            _by_sensitivity(bucket),
            "Default encryption is missing or unrecognized.",
            fix if _sensitive(bucket) else "Configure default encryption (SSE-S3 or SSE-KMS).",
        )
    elif not _sensitive(bucket):
        return
    elif kind not in KMS_TYPES:
        yield _finding("encryption", "HIGH", (
            f"Sensitive bucket uses {kind}: anyone allowed to read the files gets them decrypted, "
            "with no separate key permission."
        ), fix)
    else:
        key_id = encryption.get("key_id")
        if not isinstance(key_id, str) or not key_id or re.search(r"(^|:)alias/aws/", key_id):
            yield _finding(
                "encryption",
                "MEDIUM",
                "KMS key is missing or AWS managed, so its key policy cannot be restricted.",
                fix,
            )


def _transport(bucket):
    """Rules missing-policy, tls-inverted and tls."""
    statements = _statements(bucket)
    fix = (
        "Add a policy statement that denies everyone any request made without HTTPS, "
        "covering both the bucket and its objects."
    )
    if not statements:
        yield _finding(
            "missing-policy",
            _by_sensitivity(bucket),
            "Bucket policy is missing, empty or unreadable, so plain HTTP is accepted.",
            fix,
        )
        return

    inverted = False
    for statement in statements:
        values = {_secure_transport(*c) for c in _conditions(statement)}
        effect = statement.get("Effect")
        label = statement.get("Sid") or "without Sid"
        if effect == "Deny" and "true" in values:
            inverted = True
            yield _finding(
                "tls-inverted",
                "HIGH",
                f"The HTTPS condition in statement {label} is backwards: it blocks HTTPS and does not block HTTP.",
                "In that statement, change the aws:SecureTransport value from true to false.",
            )
        if effect == "Allow" and "false" in values:
            inverted = True
            yield _finding(
                "tls-inverted",
                "HIGH",
                f"The HTTPS condition in statement {label} is backwards: it grants access over HTTP.",
                "In that statement, change the aws:SecureTransport value from false to true.",
            )

    resources = [
        resource
        for statement in statements
        if _enforces_tls(statement)
        for resource in _as_list(statement.get("Resource"))
        if isinstance(resource, str)
    ]
    name = bucket.get("name")
    # The long suffix stands for "any key": longer than S3 allows, so only a wildcard matches it.
    on_bucket, on_objects = (
        bool(name) and any(_matches(r, f"{name}{suffix}") for r in resources)
        for suffix in ("", "/" + "\0" * 1025)
    )
    if on_objects and not on_bucket:
        yield _finding(
            "tls",
            "LOW",
            "HTTPS is required for the objects but not for the bucket itself, "
            "so requests such as listing its files can use plain HTTP.",
            "Add the bucket itself to the resources of the statement that requires HTTPS.",
        )
    elif on_bucket and not on_objects:
        yield _finding(
            "tls",
            _by_sensitivity(bucket),
            "HTTPS is required for the bucket but not for all of its objects, "
            "so files can be transferred over plain HTTP.",
            "Add all of the bucket's objects to the resources of the statement that requires HTTPS.",
        )
    elif not on_bucket and not inverted:
        yield _finding(
            "tls", _by_sensitivity(bucket), "No statement requires HTTPS, so plain HTTP is accepted.", fix
        )


def _enforces_tls(statement):
    conditions = list(_conditions(statement))
    return (
        statement.get("Effect") == "Deny"
        and "*" in _aws_principals(statement)
        and any(str(a).lower() in ("*", "s3:*") for a in _as_list(statement.get("Action")))
        and len(_dict(statement.get("Condition"))) == 1
        and len(conditions) == 1
        and _secure_transport(*conditions[0]) == "false"
    )


def _matches(pattern, path):
    # IAM only knows * and ?, so "[" must be literal for fnmatch.
    pattern = pattern.replace("[", "[[]")
    return any(
        fnmatchcase(f"arn:{partition}:s3:::{path}", pattern)
        for partition in ("aws", "aws-cn", "aws-us-gov")
    )


def _public_principal(bucket):
    for index, statement in enumerate(_statements(bucket)):
        everyone = "*" in _aws_principals(statement) or "NotPrincipal" in statement
        if statement.get("Effect") != "Allow" or not everyone:
            continue
        label = f"Statement {statement.get('Sid') or index}"
        if not statement.get("Condition"):
            yield _finding(
                "public-principal",
                "CRITICAL",
                f"{label} allows everyone with no condition.",
                "Replace the wildcard with the specific principals that need access.",
            )
        elif not any(_restrictive(*c) for c in _conditions(statement)):
            keys = ", ".join(key for _, key, _ in _conditions(statement)) or "unreadable"
            recommendation = "Name specific principals or restrict by organization, account or VPC."
            if "aws:sourcearn" in keys:
                recommendation = (
                    "Name the service principal (for example cloudfront.amazonaws.com) "
                    "instead of * and keep the aws:SourceArn condition."
                )
            yield _finding(
                "public-principal",
                _by_sensitivity(bucket),
                f"{label} allows everyone with only weak conditions (keys: {keys}).",
                recommendation,
            )


def _restrictive(operator, key, values):
    return (
        operator in RESTRICTIVE_OPERATORS
        and key in RESTRICTIVE_KEYS
        and bool(values)
        and all(isinstance(v, str) and v and not set("*?") & set(v) for v in values)
    )


def _kms_access(bucket):
    if _dict(bucket.get("encryption")).get("type") not in KMS_TYPES:
        return
    principals = bucket.get("key_policy_decrypt_principals")
    if not isinstance(principals, list) or not all(isinstance(p, str) for p in principals):
        yield _finding(
            "kms-access",
            "LOW",
            "KMS decrypt access could not be verified: principal list is missing or unreadable.",
            "Export the key policy and review who can decrypt.",
        )
        return

    if not principals:
        yield _finding(
            "kms-access",
            "LOW",
            "Files are encrypted with KMS but no principal is allowed to decrypt, so nobody can read them.",
            "Allow only the roles that need the files to decrypt with the key.",
        )

    granted = {
        p for s in _statements(bucket) if s.get("Effect") == "Allow" for p in _aws_principals(s)
    }
    roots = [p for p in principals if p.endswith(":root") or re.fullmatch(r"\d{12}", p)]
    others = [p for p in principals if p != "*" and p not in roots and p not in granted]
    if "*" in principals:
        yield _finding(
            "kms-access",
            "CRITICAL",
            "The key policy lets everyone (*) decrypt.",
            "Remove the wildcard and name the roles that need to decrypt.",
        )
    if roots:
        yield _finding(
            "kms-access",
            "MEDIUM",
            f"Decrypt is delegated to the IAM of the whole account: {', '.join(roots)}.",
            "Grant decrypt to specific roles instead of the account root.",
        )
    if others:
        yield _finding(
            "kms-access",
            "MEDIUM",
            f"Can decrypt but the bucket policy does not grant it access: {', '.join(others)}.",
            "Confirm it is needed or remove it from the key policy.",
        )


def _cloudfront(bucket):
    if _sensitive(bucket) and bucket.get("cloudfront_origin") is True:
        # MEDIUM: the export does not show whether the distribution restricts viewers.
        yield _finding(
            "sensitive-cloudfront",
            "MEDIUM",
            "Sensitive bucket is a CloudFront origin, so its files may be reachable from the internet.",
            "Remove the CloudFront origin and its policy statement, or require signed URLs or cookies.",
        )
