"""Misconfiguration rules for S3 bucket exports. A finding is a plain dict."""

import json
import re
from fnmatch import fnmatchcase

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
# Order of findings with the same severity: an existing path to the internet goes before a missing protection.
RULE_ORDER = (
    "sensitive-cloudfront",
    "block-public-access",
    "missing-policy",
    "tls-inverted",
    "tls",
    "public-principal",
    "encryption",
    "kms-access",
)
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
    """Return the findings for one bucket, sorted by priority. An empty list means OK."""
    findings = [
        *_block_public_access(bucket),
        *_cloudfront(bucket),
        *_transport(bucket),
        *_public_principal(bucket),
        *_encryption(bucket),
        *_kms_access(bucket),
    ]
    return sorted(findings, key=priority)


def hardening(bucket):
    """Return extra protection advice for a bucket. It is not a finding."""
    statements = _statements(bucket)
    for statement in statements:
        exempt = _deny_all_exceptions(statement)
        if exempt and all(_coverage(bucket, [statement])):
            advice = f"Already in place: all access is denied except for {_names(exempt)}."
            if not any(arn.endswith("/EmergencyAdministrator") for arn in exempt):
                advice += " Add an EmergencyAdministrator role to the exceptions, to avoid being locked out."
            return advice

    if not _sensitive(bucket):
        return "Not needed: the bucket is tagged as not sensitive."

    allows = [s for s in statements if s.get("Effect") == "Allow"]
    roles = {p for s in allows for p in _aws_principals(s) if p != "*"}
    services = {
        p
        for s in allows
        for p in _as_list(_dict(s.get("Principal")).get("Service"))
        if isinstance(p, str)
        # A sensitive bucket should not be behind CloudFront: see _cloudfront.
        and p != "cloudfront.amazonaws.com"
    }
    if not roles | services:
        return (
            "First identify the roles that need access, allow them in the bucket policy and create an "
            "EmergencyAdministrator role. Only then deny all other access to the bucket and its objects."
        )
    advice = (
        f"Deny all access to the bucket and its objects except for {_names(roles | services)} and an "
        "EmergencyAdministrator role. Create that role first, to avoid being locked out."
    )
    if services:
        advice += " AWS services have no role ARN: exempt them by aws:SourceArn, or they will be blocked."
    return advice


def _names(arns):
    return ", ".join(sorted(arn.rsplit("/", 1)[-1] for arn in arns))


def _deny_all_exceptions(statement):
    """Return who is exempt from a Deny of everything to everyone, or [] if it is not one."""
    conditions = list(_conditions(statement))
    if not _denies_everyone_everything(statement) or "aws:principalarn" not in [key for _, key, _ in conditions]:
        return []
    for operator, key, values in conditions:
        if (
            operator not in ("stringnotequals", "stringnotlike", "arnnotequals", "arnnotlike")
            or key not in ("aws:principalarn", "aws:sourcearn")
            or not _exact(values)
        ):
            return []
    return [value for _, _, values in conditions for value in values]


def priority(finding):
    return SEVERITIES.index(finding["severity"]), RULE_ORDER.index(finding["rule"])


def _finding(rule, severity, message, why, recommendation):
    return {
        "rule": rule,
        "severity": severity,
        "message": message,
        "why": why,
        "recommendation": recommendation,
    }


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


def _data(bucket):
    if not _sensitive(bucket):
        return "the bucket holds no sensitive data"
    if _dict(bucket.get("tags")).get("sensitive") is None:
        return "the bucket has no sensitivity tag, so it is treated as sensitive"
    return "the bucket holds sensitive data"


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
    if not off:
        return
    message = f"Block Public Access settings not enabled: {', '.join(off)}."
    why = f"Without this protection the bucket could be opened to anyone, and {_data(bucket)}."
    fix = "Enable all four Block Public Access settings on the bucket."
    if _sensitive(bucket):
        # The export has no ACLs, so public exposure can be neither confirmed nor ruled out.
        yield _finding(
            "block-public-access",
            "HIGH",
            f"{message} The export does not include ACLs, so it cannot confirm whether the data is public.",
            why,
            f"{fix} Check the bucket and object ACLs: if any grants public access, escalate to critical.",
        )
    else:
        yield _finding("block-public-access", "LOW", message, why, fix)


def _cloudfront(bucket):
    if _sensitive(bucket) and bucket.get("cloudfront_origin") is True:
        yield _finding(
            "sensitive-cloudfront",
            "HIGH",
            "Sensitive bucket is behind CloudFront. The export does not include the distribution settings, "
            "so it cannot confirm whether the files are public.",
            f"A public distribution could serve the files to the internet, and {_data(bucket)}.",
            "Take the bucket out from behind CloudFront: remove the origin and its policy statement. "
            "Check the distribution: if it serves these files publicly, escalate to critical.",
        )


def _encryption(bucket):
    encryption = _dict(bucket.get("encryption"))
    kind = encryption.get("type")
    fix = "Use SSE-KMS with a customer managed key, and let only the roles that need the files decrypt."
    if kind not in ("SSE-S3", *KMS_TYPES):
        yield _finding(
            "encryption",
            _by_sensitivity(bucket),
            "Default encryption is missing or unrecognized.",
            f"The export does not show how the files are protected, and {_data(bucket)}.",
            fix if _sensitive(bucket) else "Configure default encryption (SSE-S3 or SSE-KMS).",
        )
    elif not _sensitive(bucket):
        return
    elif kind not in KMS_TYPES:
        yield _finding(
            "encryption",
            "MEDIUM",
            f"Sensitive bucket uses {kind} instead of KMS.",
            "The files are encrypted, but anyone allowed to read them gets them decrypted: "
            "there is no separate key permission.",
            fix,
        )
    else:
        key_id = encryption.get("key_id")
        if not isinstance(key_id, str) or not key_id or re.search(r"(^|:)alias/aws/", key_id):
            yield _finding(
                "encryption",
                "MEDIUM",
                "KMS key is missing or AWS managed.",
                "The files are encrypted, but you cannot choose who may use an AWS managed key.",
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
            f"Data sent over HTTP can be intercepted, and {_data(bucket)}.",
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
                "The policy looks correct but does the opposite: data can travel over HTTP and be intercepted.",
                "In that statement, change the aws:SecureTransport value from true to false.",
            )
        if effect == "Allow" and "false" in values:
            inverted = True
            yield _finding(
                "tls-inverted",
                "HIGH",
                f"The HTTPS condition in statement {label} is backwards: it grants access over HTTP.",
                "The policy looks correct but does the opposite: data can travel over HTTP and be intercepted.",
                "In that statement, change the aws:SecureTransport value from false to true.",
            )

    on_bucket, on_objects = _coverage(bucket, [s for s in statements if _enforces_tls(s)])
    if on_objects and not on_bucket:
        yield _finding(
            "tls",
            "LOW",
            "HTTPS is required for the objects but not for the bucket itself, "
            "so requests such as listing its files can use plain HTTP.",
            "The files themselves are protected: only details such as file names could be intercepted.",
            "Add the bucket itself to the resources of the statement that requires HTTPS.",
        )
    elif on_bucket and not on_objects:
        yield _finding(
            "tls",
            _by_sensitivity(bucket),
            "HTTPS is required for the bucket but not for all of its objects, "
            "so files can be transferred over plain HTTP.",
            f"Files sent over HTTP can be intercepted, and {_data(bucket)}.",
            "Add all of the bucket's objects to the resources of the statement that requires HTTPS.",
        )
    elif not on_bucket and not inverted:
        yield _finding(
            "tls",
            _by_sensitivity(bucket),
            "No statement requires HTTPS, so plain HTTP is accepted.",
            f"Data sent over HTTP can be intercepted, and {_data(bucket)}.",
            fix,
        )


def _enforces_tls(statement):
    conditions = list(_conditions(statement))
    return (
        _denies_everyone_everything(statement)
        and len(_dict(statement.get("Condition"))) == 1
        and len(conditions) == 1
        and _secure_transport(*conditions[0]) == "false"
    )


def _denies_everyone_everything(statement):
    return (
        statement.get("Effect") == "Deny"
        and "*" in _aws_principals(statement)
        and any(str(a).lower() in ("*", "s3:*") for a in _as_list(statement.get("Action")))
    )


def _coverage(bucket, statements):
    """Tell whether the statements cover the bucket itself and all of its objects."""
    resources = [r for s in statements for r in _as_list(s.get("Resource")) if isinstance(r, str)]
    name = bucket.get("name")
    # The long suffix stands for "any key": longer than S3 allows, so only a wildcard matches it.
    return [
        bool(name) and any(_matches(r, f"{name}{suffix}") for r in resources)
        for suffix in ("", "/" + "\0" * 1025)
    ]


def _matches(pattern, path):
    # IAM only knows * and ?, so "[" must be literal for fnmatch.
    pattern = pattern.replace("[", "[[]")
    return any(
        fnmatchcase(f"arn:{partition}:s3:::{path}", pattern)
        for partition in ("aws", "aws-cn", "aws-us-gov")
    )


def _public_principal(bucket):
    restricted = _restricts_public(bucket)
    for index, statement in enumerate(_statements(bucket)):
        conditions = list(_conditions(statement))
        if not _allows_everyone(statement):
            continue
        if any(_restrictive(*c, RESTRICTIVE_KEYS) for c in conditions):
            continue
        message = f"Statement {statement.get('Sid') or index} allows everyone (*)"
        fix = "Replace the wildcard with the specific principals that need access."
        if not statement.get("Condition"):
            if restricted:
                message += " with no condition."
                severity = _by_sensitivity(bucket)
                why = (
                    "Block Public Access keeps the public out, but any user or role in the AWS account "
                    f"can use this access, and {_data(bucket)}."
                )
            else:
                severity = "CRITICAL"
                message += " with no condition, and Block Public Access is not enabled to stop it."
                why = (
                    "The policy opens the bucket to the internet and the protection that would block it is off, "
                    f"and {_data(bucket)}. With that protection on, it would be {_by_sensitivity(bucket)}."
                )
                fix += " Enable all four Block Public Access settings now."
        elif any(_restrictive(*c, ("aws:sourcearn",)) for c in conditions):
            severity = "MEDIUM"
            message += ", limited only by an ARN condition (aws:SourceArn)."
            why = "The wildcard is too broad, but the ARN condition limits access to one specific resource."
            fix = (
                "If the access is still needed, name the service principal "
                "(for example cloudfront.amazonaws.com) instead of * and keep the ARN condition."
            )
        else:
            severity = "HIGH"
            keys = ", ".join(key for _, key, _ in conditions) or "unreadable"
            message += f" with only weak conditions (keys: {keys})."
            why = f"No specific ARN, account or network limits who can get in, and {_data(bucket)}."
        if not _sensitive(bucket) and _read_only(statement):
            severity = "LOW"
            why = "Anyone may be able to read the files, but the bucket holds no sensitive data."
        yield _finding("public-principal", severity, message, why, fix)


def _restricts_public(bucket):
    # This setting limits a public policy to the bucket owner's account and AWS services.
    return _dict(bucket.get("public_access_block")).get("RestrictPublicBuckets") is True


def _allows_everyone(statement):
    everyone = "*" in _aws_principals(statement) or "NotPrincipal" in statement
    return statement.get("Effect") == "Allow" and everyone


def _read_only(statement):
    actions = [str(a).lower() for a in _as_list(statement.get("Action"))]
    return bool(actions) and all(a.startswith(("s3:get", "s3:list")) for a in actions)


def _restrictive(operator, key, values, keys):
    """Tell whether a condition pins one of the given keys to exact values."""
    return operator in RESTRICTIVE_OPERATORS and key in keys and _exact(values)


def _exact(values):
    return bool(values) and all(isinstance(v, str) and v and not set("*?") & set(v) for v in values)


def _kms_access(bucket):
    if _dict(bucket.get("encryption")).get("type") not in KMS_TYPES:
        return
    principals = bucket.get("key_policy_decrypt_principals")
    if not isinstance(principals, list) or not all(isinstance(p, str) for p in principals):
        yield _finding(
            "kms-access",
            "LOW",
            "KMS decrypt access could not be verified: principal list is missing or unreadable.",
            "This is missing information, not a confirmed problem.",
            "Export the key policy and review who can decrypt.",
        )
        return

    if not principals:
        yield _finding(
            "kms-access",
            "LOW",
            "Files are encrypted with KMS but no principal is allowed to decrypt, so nobody can read them.",
            "This breaks access to the files but does not expose them.",
            "Allow only the roles that need the files to decrypt with the key.",
        )

    granted = {
        p for s in _statements(bucket) if s.get("Effect") == "Allow" for p in _aws_principals(s)
    }
    roots = [p for p in principals if p.endswith(":root") or re.fullmatch(r"\d{12}", p)]
    others = [p for p in principals if p != "*" and p not in roots and p not in granted]
    if "*" in principals:
        open_policy = not _restricts_public(bucket) and any(
            _allows_everyone(s) and not s.get("Condition") for s in _statements(bucket)
        )
        message = "The key policy lets everyone (*) decrypt"
        severity = "CRITICAL" if _sensitive(bucket) else "MEDIUM"
        if open_policy:
            message += ", the bucket policy allows everyone (*) and Block Public Access is not enabled to stop it."
            why = f"Outsiders can both get the files and decrypt them, and {_data(bucket)}."
        elif bucket.get("cloudfront_origin") is True:
            message += " and the bucket is behind CloudFront."
            why = f"CloudFront can decrypt the files and serve them to the internet, and {_data(bucket)}."
        else:
            severity = _by_sensitivity(bucket)
            message += "."
            why = (
                "The key no longer protects the files, but nothing in the export lets outsiders reach them, "
                f"and {_data(bucket)}."
            )
        yield _finding(
            "kms-access",
            severity,
            message,
            why,
            "Remove the wildcard and name the roles that need to decrypt.",
        )
    if roots:
        yield _finding(
            "kms-access",
            "MEDIUM",
            f"Decrypt is delegated to the IAM of the whole account: {', '.join(roots)}.",
            "Any role in the account could be given decrypt access without changing the key policy.",
            "Grant decrypt to specific roles instead of the account root.",
        )
    if others:
        yield _finding(
            "kms-access",
            "MEDIUM",
            f"Can decrypt but the bucket policy does not grant it access: {', '.join(others)}.",
            "More identities than expected can decrypt. They still need access to the files, but IAM policies "
            "are not in the export, so access that way cannot be ruled out.",
            "Confirm it is needed or remove it from the key policy.",
        )
