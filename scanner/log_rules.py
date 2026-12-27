"""Sensitive data detectors for JSONL logs. Every secret is masked before it leaves this module."""

import json
import re

from scanner.bucket_rules import SEVERITIES

EVIDENCE_LIMIT = 300
MAX_SECRETS = 100

# A variable name followed by "=", or a quoted key followed by ":". Plain "password: text" is prose.
ASSIGNMENT = re.compile(
    r"""(?<=["'])([\w.-]++)\\*+["'][ \t]*+:[ \t]*+|(?<![\w.-])([\w.-]++)(?:[ \t]++=[ \t]*+|=)"""
)
SECRET_NAME = re.compile(
    r"(?:PASSWORD|PASSWD|_PWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIALS?)$",
    re.IGNORECASE,
)
# The assigned value: quoted, quoted inside an escaped string (\"value\"), or up to the next space.
VALUE = re.compile(
    r"""[ \t]*+(?:(["'])((?:\\.|(?!\1)[^\\])*+)|(\\++["'])(.*?)(?:(?<!\\)(?=\3)|\Z))"""
    r"""|((?:(?:bearer|basic)[ \t]++)?+\S++)""",
    re.IGNORECASE | re.DOTALL,
)
# Empty or already hidden values, and nested objects or lists, whose own keys are checked instead.
NOT_A_SECRET = re.compile(
    r"""|(?:null|none|true|false)(?:[,}\]].*)?|[*x]+|\[redacted|<[^<>]*>|\$\{[^{}]*|[\[{]["'{\[\]}\\].*""",
    re.IGNORECASE | re.DOTALL,
)
# Part of a presigned URL: masked, but not a finding of its own.
SESSION_TOKEN = re.compile(r"""X-Amz-Security-Token=([^&\s"'<>\\]++)""", re.IGNORECASE)

# What stands right before a presigned URL, such as "PUT https://" or "presign put https://".
# Lowercase "get" alone is ordinary text ("failed to get https://").
METHOD = re.compile(r"\b(?:GET|PUT|presign(?:ed)?[ _-](?i:get|put))$")
METHOD_TEXT = {
    "PUT": (
        "Possible tampering: a presigned upload URL was written to the log with its signature.",
        ("Until it expires, anyone who can read the log could use it to overwrite that file without "
        "AWS credentials. It does not let them read it."),
    ),
    "GET": (
        "Possible data exposure: a presigned download URL was written to the log with its signature.",
        ("Until it expires, anyone who can read the log could use it to download that file without "
        "AWS credentials. It does not let them change it."),
    ),
}

# Fixed start of a key id or JWT: it tells the type of secret and is the same for everyone.
TYPE_MARKER = re.compile(r"AKIA|ASIA|eyJ")

# (pattern, rule, severity, message, why, recommendation). The last group that matches is the secret.
DETECTORS = [
    (
        re.compile(
            r"""\b[a-z][a-z0-9+.-]{1,20}+://[^\s:/@"'<>]{0,100}+:([^\s/"'<>]{1,200})@""",
            re.IGNORECASE,
        ),
        "url-password",
        "CRITICAL",
        "URL with a password, such as a database connection, is written to the log.",
        "Anyone who can read the log gets the password together with the user and server it belongs to.",
        "Change the password, keep it in a secrets manager and log the URL without credentials.",
    ),
    (
        re.compile(
            r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----"
            r"(?=(?:(?!-----).){0,200}?[A-Za-z0-9+/=]{16})(.*?)(?:-----END|\Z)",
            re.DOTALL,
        ),
        "private-key",
        "CRITICAL",
        "Private key is written to the log.",
        "Anyone who can read the log can act as the owner of the key until it is replaced.",
        "Replace the key pair, revoke the old one and keep private keys in a secrets manager.",
    ),
    (
        # Only after "Authorization", and not a lowercase word: "basic authentication" is ordinary text.
        re.compile(
            r"""(?i:\bauthorization\\*+["']?[ \t]*+[:=][ \t]*+\\*+["']?basic)[ \t]++"""
            r"""(?=[a-z]*+[A-Z0-9+/=_-])([\w+/-]{6,}+={0,2})""",
            re.ASCII,
        ),
        "basic-auth",
        "CRITICAL",
        "Basic Authorization header is written to the log.",
        "It holds the user and password in base64, which anyone can decode, and it does not expire.",
        "Change the password and drop the Authorization header from logs.",
    ),
    (
        re.compile(
            r"\bbearer[ \t]++(?=[\w.~+/-]*\d)([\w.~+/=-]{16,}+)"
            r"|(?<![\w-])((?-i:eyJ)[\w-]*+\.[\w-]++\.[\w-]++)",
            re.IGNORECASE,
        ),
        "bearer-token",
        "HIGH",
        "Bearer or JWT token is written to the log.",
        "Whoever reads the log can act as its owner, but tokens normally expire.",
        "Revoke the token or session and drop the Authorization header from logs.",
    ),
    (
        re.compile(
            r"""X-Amz-Signature=([0-9a-f]++)"""
            r"""|AWSAccessKeyId=[^\s"'<>]{0,300}?[&;]Signature=([^&\s"'<>\\]++)"""
            r"""|[?&;]Signature=([^&\s"'<>\\]++)(?=[^\s"'<>]{0,300}?AWSAccessKeyId=)""",
            re.IGNORECASE,
        ),
        "presigned-url",
        "HIGH",
        "Possible data exposure: a presigned URL was written to the log with its signature.",
        ("Until it expires, anyone who can read the log could use it without AWS credentials to download "
        "or overwrite that file. The log does not show which of the two it allows."),
        ("Log only bucket and object key and use a short expiry. If the URL is still valid, "
        "invalidate it by disabling the signing credentials."),
    ),
    (
        re.compile(r"\b(AKIA[A-Z0-9]{16})\b"),
        "access-key-id",
        "MEDIUM",
        "Long-term IAM user access key id is written to the log.",
        "The id alone gives no access, but it shows that a credential that never expires is in use.",
        "Rotate the key and use a role with temporary credentials.",
    ),
    (
        re.compile(r"\b(ASIA[A-Z0-9]{16})\b"),
        "access-key-id",
        "LOW",
        "Temporary access key id is written to the log.",
        "The id alone gives no access and the credential expires by itself.",
        "Check which role session it belongs to and keep credentials out of logs.",
    ),
]


def scan_logs(path):
    """Return the number of non-blank lines and their findings, most severe first."""
    findings = []
    scanned = 0
    with open(path, encoding="utf-8", errors="replace") as file:
        for number, line in enumerate(file, 1):
            line = line.lstrip("\ufeff").strip()
            if line:
                scanned += 1
                findings += _scan_line(number, line)
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["line"]))
    return {"lines_scanned": scanned, "findings": findings}


def _scan_line(number, line):
    findings, secrets = [], []
    try:
        record = json.loads(line)
        fields = list(_fields("", record)) if isinstance(record, dict) else None
    except (ValueError, RecursionError):
        fields = None
    if fields is None:
        record, fields = {}, [("message", line)]
        findings.append(_finding(
            "unreadable-line",
            "LOW",
            "Line is not a readable JSON object; its raw text was still scanned.",
            "Not a leak, but tools that expect JSON will skip this line.",
            "Fix the log writer so that every line is one JSON object.",
        ))

    shown = []
    for key, value in fields:
        text = value if key == "message" else f"{key}={value}"
        if SECRET_NAME.search(key) and _is_secret(value):
            # The whole field is the secret, even if it contains spaces.
            findings.append(_assigned(key))
            secrets.append(value)
        else:
            _detect(text, findings, secrets)
        if key != "id":
            shown.append(text)

    if not findings:
        return []
    record_id = record.get("id")
    evidence = _mask(" ".join(shown), secrets)[:EVIDENCE_LIMIT]
    # Another finding already shows the whole line, so a key id only shows its own fragment.
    repeated = any(f["rule"] != "access-key-id" for f in findings)
    return [
        {
            "line": number,
            "id": None if record_id is None else _mask(str(record_id), secrets),
            **finding,
            # Both may name the variable, and the log controls that name.
            "message": _mask(finding["message"], secrets),
            "recommendation": _mask(finding["recommendation"], secrets),
            "evidence": finding.get("evidence", evidence) if repeated else evidence,
        }
        for finding in findings
    ]


def _fields(key, value):
    """Yield every (key, text) in a record, however nested."""
    if isinstance(value, dict):
        for name, child in value.items():
            yield from _fields(name, child)
    elif isinstance(value, list):
        for child in value:
            yield from _fields(key, child)
    else:
        yield key, str(value)


def _detect(text, findings, secrets):
    """Add to both lists what is found in the text."""
    end = 0
    for match in ASSIGNMENT.finditer(text):
        name = match[match.lastindex]
        if match.start() < end or not SECRET_NAME.search(name) or name.lower().startswith("x-amz-"):
            continue
        value = VALUE.match(text, match.end())
        if value and _is_secret(value[value.lastindex]):
            end = value.end()
            findings.append(_assigned(name))
            secrets.append(value[value.lastindex])

    for pattern, *details in DETECTORS:
        for match in pattern.finditer(text):
            secret = match[match.lastindex]
            # Do not report twice a token that is already part of another secret.
            if _is_secret(secret) and not any(secret in known for known in secrets):
                finding = _finding(*details)
                if finding["rule"] == "presigned-url":
                    before_url = text[: text.rfind(" ", 0, match.start()) + 1][-20:].rstrip()
                    method = METHOD.search(before_url)
                    if method:
                        finding["message"], finding["why"] = METHOD_TEXT[method[0][-3:].upper()]
                elif finding["rule"] == "access-key-id":
                    finding["evidence"] = _hidden(secret)
                findings.append(finding)
                secrets.append(secret)
    secrets += SESSION_TOKEN.findall(text)


def _is_secret(value):
    return not NOT_A_SECRET.fullmatch(value.rstrip("\"'}],;\\"))


def _finding(rule, severity, message, why, recommendation):
    return {
        "rule": rule, "severity": severity, "message": message, "why": why, "recommendation": recommendation,
    }


def _assigned(name):
    return _finding(
        "secret-assignment",
        "CRITICAL",
        f"Secret value assigned to {name} is written to the log.",
        "Anyone who can read the log can use this credential, normally until someone changes it.",
        f"Rotate {name}, stop writing environment variables to logs and keep it in a secrets manager.",
    )


def _hidden(secret):
    marker = TYPE_MARKER.match(secret)
    return (marker[0] if marker else "") + "****"


def _mask(text, secrets):
    """Hide every occurrence of each secret."""
    if len(secrets) > MAX_SECRETS:
        # Too many to replace one by one in a hostile line: hide all of it.
        return "****"
    if secrets:
        longest_first = sorted(set(secrets), key=len, reverse=True)
        text = re.sub(
            "|".join(map(re.escape, longest_first)),
            lambda m: _hidden(m[0]),
            text,
        )
    # JSON can decode to lone surrogates, which cannot be written to a UTF-8 report.
    return text.encode("utf-8", "replace").decode("utf-8")
