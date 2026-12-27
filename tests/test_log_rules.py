import json

import pytest

from scanner.log_rules import scan_logs

PASSWORD = "Fake&Pass,word;123"
TOKEN = "fake0token0fake0token0123"
JWT = "eyJmYWtlIjoxfQ.eyJmYWtlIjoyfQ.ZmFrZXNpZ25hdHVyZQ"
KEY_ID = "AKIAIOSFODNN7EXAMPLE"
TEMP_ID = "ASIA" + KEY_ID[4:]
SIGNATURE = "0123456789abcdef" * 4
SESSION = "FakeSessionToken%2F000111222"
SIGV4 = (
    "https://demo.s3.amazonaws.com/a.csv?X-Amz-Algorithm=AWS4-HMAC-SHA256"
    f"&X-Amz-Credential={TEMP_ID}%2F20260101&X-Amz-Security-Token={SESSION}&X-Amz-Signature={SIGNATURE}"
)
SIGV2 = f"https://demo.s3.amazonaws.com/a?AWSAccessKeyId={KEY_ID}&Expires=1&Signature=FakeSig%2B000%3D"
SIGV2_REORDERED = f"https://demo.s3.amazonaws.com/a?Signature=FakeSig%2B000%3D&AWSAccessKeyId={KEY_ID}"


def scan(tmp_path, *lines):
    path = tmp_path / "demo.jsonl"
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    return scan_logs(path)


def record(message="", **fields):
    return json.dumps({"id": "d1", "message": message, **fields})


def rules(result):
    return [f["rule"] for f in result["findings"]]


def assert_hidden(result, *values):
    output = json.dumps(result, ensure_ascii=False)
    for value in values:
        assert value not in output


@pytest.mark.parametrize(
    "line",
    [
        record(f"env DB_PASSWORD={PASSWORD} LOG=1"),
        record(f"PGPASSWD='{PASSWORD}'"),
        record(f'MYSQL_PWD = "{PASSWORD}"'),
        record(f'config {{"client_secret": "{PASSWORD}"}}'),
        record(json.dumps(json.dumps({"apiKey": PASSWORD}))),
        record(env={"DB_PASSWORD": PASSWORD}),
        record(ctx={"cmd": f'export AWS_SECRET_ACCESS_KEY="{PASSWORD}"'}),
        record(**{"X-Api-Key": PASSWORD}),
        record(f"GH_TOKEN={PASSWORD}"),
        record(f"SERVICE_CREDENTIALS={PASSWORD}"),
        record(f'PRIVATE_KEY="{PASSWORD}'),
    ],
)
def test_secret_assignment(tmp_path, line):
    result = scan(tmp_path, line)

    assert rules(result) == ["secret-assignment"]
    assert result["findings"][0]["severity"] == "CRITICAL"
    assert result["findings"][0]["why"]
    assert "****" in result["findings"][0]["evidence"]
    assert_hidden(result, PASSWORD, PASSWORD[:8])


@pytest.mark.parametrize(
    "message",
    [
        "password field was empty",
        "reset password email sent",
        "the password is stored in the vault",
        "password: something",
        '"forgot password": yes',
        "DB_PASSWORD= LOG=1",
        'DB_PASSWORD="" done',
        "DB_PASSWORD=null API_TOKEN=none SECRET=true TOKEN=false",
        "DB_PASSWORD=**** TOKEN=xxxxx SECRET=[REDACTED] API_KEY=<hidden> PASSWD=${DB_PASS}",
        "PWD=/home/demo max_tokens=100",
        "X-Amz-Security-Token=fake",
        "Bearer authentication required",
        "Bearer abcdefghijklmnopqrstuvwxyz",
        "eyJonly.two",
        "https://demo.example/a?Signature=abc",
        "https://demo.example/a?X-Amz-Signature=",
        "AKIA123 XAKIAIOSFODNN7EXAMPLE",
    ],
)
def test_harmless_text(tmp_path, message):
    assert scan(tmp_path, record(message)) == {"lines_scanned": 1, "findings": []}


@pytest.mark.parametrize(
    ("message", "secret"),
    [
        (f"Authorization: Bearer {TOKEN}", TOKEN),
        (f"Authorization: bearer {JWT}", JWT),
        (f"session {JWT} opened", JWT),
    ],
)
def test_bearer_token(tmp_path, message, secret):
    result = scan(tmp_path, record(message))

    assert rules(result) == ["bearer-token"]
    assert_hidden(result, secret)


def test_token_inside_assignment_is_one_finding(tmp_path):
    result = scan(tmp_path, record(f"API_TOKEN={JWT} AUTH_TOKEN=Bearer short9"))

    assert rules(result) == ["secret-assignment", "secret-assignment"]
    assert_hidden(result, JWT, "short9")


@pytest.mark.parametrize(
    ("url", "signature", "id_rule_severity"),
    [
        (SIGV4, SIGNATURE, "LOW"),
        (SIGV2, "FakeSig%2B000%3D", "MEDIUM"),
        (SIGV2_REORDERED, "FakeSig%2B000%3D", "MEDIUM"),
    ],
)
def test_presigned_url_and_key_id(tmp_path, url, signature, id_rule_severity):
    result = scan(tmp_path, record(f"GET {url}"))

    assert rules(result) == ["presigned-url", "access-key-id"]
    assert result["findings"][1]["severity"] == id_rule_severity
    assert_hidden(result, signature, SESSION, KEY_ID, TEMP_ID)


@pytest.mark.parametrize(
    ("before", "expected"),
    [
        ("presign put ", "overwrite that file"),
        ("PUT ", "overwrite that file"),
        ("presigned_get ", "download that file"),
        ("GET ", "download that file"),
        ("failed to get ", "does not show which"),
        ("OUTPUT ", "does not show which"),
        ("", "does not show which"),
    ],
)
def test_presigned_url_method(tmp_path, before, expected):
    finding = scan(tmp_path, record(f"{before}{SIGV4}"))["findings"][0]

    assert finding["severity"] == "HIGH"
    assert expected in finding["why"]


def test_key_id_evidence_is_not_repeated(tmp_path):
    with_url = scan(tmp_path, record(f"PUT {SIGV2}"))["findings"]
    alone = scan(tmp_path, record(f"using key {KEY_ID}"))["findings"]

    assert with_url[1]["evidence"] == "AKIA****"
    assert alone[0]["evidence"] == "using key AKIA****"


def test_two_secrets_and_a_repeat_on_one_line(tmp_path):
    result = scan(tmp_path, record(f"DB_PASSWORD={PASSWORD} Bearer {TOKEN} retry with {PASSWORD}"))

    assert rules(result) == ["secret-assignment", "bearer-token"]
    assert_hidden(result, PASSWORD, TOKEN)


def test_secret_in_id_is_masked(tmp_path):
    result = scan(tmp_path, json.dumps({"id": JWT, "message": f"TOKEN={PASSWORD}"}))

    assert result["findings"][0]["id"] == "eyJ****"
    assert_hidden(result, JWT, PASSWORD)


@pytest.mark.parametrize("line", [f'{{"message": "DB_PASSWORD={PASSWORD}', f'["TOKEN={PASSWORD}"]'])
def test_unreadable_line_is_still_scanned(tmp_path, line):
    result = scan(tmp_path, line, record(f"TOKEN={TOKEN}"))

    assert rules(result) == ["secret-assignment", "secret-assignment", "unreadable-line"]
    assert result["lines_scanned"] == 2
    assert_hidden(result, PASSWORD, TOKEN)


@pytest.mark.parametrize("line", ["[" * 100_000, "a" * 100_000, "\\" * 100_000, "eyJ-" * 25_000])
def test_hostile_line_does_not_crash(tmp_path, line):
    assert rules(scan(tmp_path, line)) == ["unreadable-line"]


def test_line_full_of_secrets_is_hidden(tmp_path):
    result = scan(tmp_path, record(" ".join(f"TOKEN=fake{i}" for i in range(2_000))))

    assert len(result["findings"]) == 2_000
    assert {f["evidence"] for f in result["findings"]} == {"****"}


def test_lone_surrogate_and_invalid_utf8(tmp_path):
    path = tmp_path / "demo.jsonl"
    path.write_bytes(b'{"message": "TOKEN=fake\\ud800value"}\n\xff\xfe\n')

    json.dumps(scan_logs(path), ensure_ascii=False).encode("utf-8")


def test_evidence_is_truncated_after_masking(tmp_path):
    result = scan(tmp_path, record("." * 290 + f" TOKEN={PASSWORD}"))

    assert len(result["findings"][0]["evidence"]) <= 300
    assert_hidden(result, PASSWORD[:4])


def test_empty_file_and_missing_file(tmp_path):
    assert scan(tmp_path) == {"lines_scanned": 0, "findings": []}
    with pytest.raises(OSError, match="nope"):
        scan_logs(tmp_path / "nope.jsonl")


def test_sorted_by_severity_then_line(tmp_path):
    result = scan(tmp_path, record(KEY_ID), "", record(f"TOKEN={TOKEN}"), record(JWT), record(f"TOKEN={TOKEN}"))

    assert [(f["severity"], f["line"]) for f in result["findings"]] == [
        ("CRITICAL", 3), ("CRITICAL", 5), ("HIGH", 4), ("MEDIUM", 1),
    ]
    assert result["lines_scanned"] == 4
    assert result["findings"][0]["id"] == "d1"


def test_secret_in_variable_name_is_masked_in_the_advice(tmp_path):
    result = scan(tmp_path, record(f"{TOKEN}_PASSWORD={TOKEN}"))

    assert result["findings"][0]["recommendation"].startswith("Rotate ****_PASSWORD")
    assert_hidden(result, TOKEN)


PEM_BODY = "FakeKeyBody000111222333444555"
BASIC = "ZmFrZTpmYWtlLXBhc3M="


@pytest.mark.parametrize(
    ("line", "rule", "secret"),
    [
        (record("connect postgres://demo:Fake1pass@db.example/x"), "url-password", "Fake1pass"),
        (record("connect redis://:Fake1p@ss@db.example:6379"), "url-password", "Fake1p"),
        (record(DATABASE_URL="mysql+pymysql://demo:Fake1pass@db.example/x"), "url-password", "Fake1pass"),
        (record(f"-----BEGIN RSA PRIVATE KEY-----\n{PEM_BODY}\n-----END RSA PRIVATE KEY-----"), "private-key", PEM_BODY),
        (record(f"-----BEGIN PRIVATE KEY-----\\n{PEM_BODY}\\nMore0"), "private-key", PEM_BODY),
        (record(f"Authorization: Basic {BASIC}"), "basic-auth", BASIC),
        (record(headers={"Authorization": f"Basic {BASIC}"}), "basic-auth", BASIC),
        (record(json.dumps(json.dumps({"authorization": f"Basic {BASIC}"}))), "basic-auth", BASIC),
    ],
)
def test_url_password_private_key_and_basic_auth(tmp_path, line, rule, secret):
    result = scan(tmp_path, line)

    assert rules(result) == [rule]
    assert result["findings"][0]["severity"] == "CRITICAL"
    assert_hidden(result, secret, "p@ss", "More0")


@pytest.mark.parametrize(
    "message",
    [
        "GET https://demo.example:8443/a@b",
        "postgres://demo@db.example/x",
        "postgres://demo:****@db.example/x and postgres://demo:${DB_PASS}@db.example/x",
        "-----BEGIN PUBLIC KEY-----FakeKeyBody000111222333-----END PUBLIC KEY-----",
        "-----BEGIN PRIVATE KEY-----[REDACTED]-----END PRIVATE KEY-----",
        "basic authentication required",
        "Authorization: Basic authentication failed",
        "Authorization: Basic ****",
    ],
)
def test_harmless_urls_keys_and_headers(tmp_path, message):
    assert rules(scan(tmp_path, record(message))) == []


def test_only_the_type_marker_of_a_secret_is_shown(tmp_path):
    long_password = "FakeLongPassword000111222"
    result = scan(tmp_path, record(f"TOKEN={long_password} {JWT} {KEY_ID}"))

    assert result["findings"][0]["evidence"] == "TOKEN=**** eyJ**** AKIA****"
