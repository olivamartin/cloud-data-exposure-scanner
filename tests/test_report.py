from scanner.bucket_rules import BPA_SETTINGS
from scanner.report import build_report, render_html

PAYLOAD = '<script>alert("x")</script>'


def _report(buckets, lines=0, logs=(), **summary):
    zeros = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    return {
        "generated_at": "2026-01-01T00:00:00+00:00",
        "summary": {"buckets": zeros | summary, "logs": zeros | {"HIGH": len(logs)}},
        "buckets": buckets,
        "logs": {"lines_scanned": lines, "findings": list(logs)},
        "limits": ["Demo limit."],
        "hardening": "Demo advice.",
    }


def _bucket(name, *messages):
    findings = [
        {
            "rule": "demo-rule",
            "severity": "HIGH",
            "message": m,
            "why": f"Because {m}",
            "recommendation": "Fix demo.",
        }
        for m in messages
    ]
    status = "FINDINGS" if findings else "OK"
    return {"name": name, "status": status, "findings": findings, "hardening": f"Harden {name}"}


def _log_finding(**values):
    return {
        "line": 7,
        "id": "demo-07",
        "rule": "demo-rule",
        "severity": "HIGH",
        "message": "Demo message.",
        "why": "Demo reason.",
        "recommendation": "Rotate demo.",
        "evidence": "key=demo****",
    } | values


def test_scan_values_are_escaped():
    page = render_html(_report([_bucket(PAYLOAD, PAYLOAD)], HIGH=1))
    assert "<script" not in page
    assert page.count("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;") == 4


def test_buckets_and_summary_render():
    buckets = [_bucket("demo-clean"), _bucket("demo-open", "First.", "Second.")]
    page = render_html(_report(buckets, HIGH=2))
    assert 'Buckets</th><td>2</td><td>1</td><td>1</td><td>2</td>' in page
    assert "No misconfigurations found" in page
    assert 'rowspan="2">demo-open</th>' in page
    assert page.count("Fix demo.") == 2
    assert '<td rowspan="1">Harden demo-clean</td>' in page
    assert page.count("Harden demo-open") == 1
    assert "<strong>Why HIGH:</strong> Because First." in page
    assert page.count("Demo limit.") == page.count("Demo advice.") == 1
    bucket_part, log_part = page.split("<h2>Log findings</h2>")
    assert ">HIGH</span><strong>2</strong>" in bucket_part
    assert ">LOW</span><strong>0</strong>" in bucket_part
    assert ">HIGH</span><strong>0</strong>" in log_part


def test_buckets_sorted_by_worst_finding():
    protected = {
        "public_access_block": dict.fromkeys(BPA_SETTINGS, True),
        "encryption": {"type": "SSE-KMS", "key_id": "alias/demo"},
        "key_policy_decrypt_principals": ["*"],
    }
    kms = {"name": "demo-critical", "cloudfront_origin": True} | protected
    cdn = {"name": "demo-cdn", "cloudfront_origin": True} | protected
    cdn["key_policy_decrypt_principals"] = []
    http = {"name": "demo-http"} | protected | {"key_policy_decrypt_principals": []}
    report = build_report([http, cdn, {"name": "demo-open"}, kms], {"findings": []})
    names = [bucket["name"] for bucket in report["buckets"]]
    assert names == ["demo-critical", "demo-cdn", "demo-open", "demo-http"]


def test_no_buckets():
    page = render_html(_report([]))
    assert "contains no buckets" in page
    assert "Bucket</th>" not in page


def test_log_values_are_escaped():
    finding = _log_finding(evidence=PAYLOAD, message=PAYLOAD)
    page = render_html(_report([], lines=1, logs=[finding]))
    assert "<script" not in page
    assert page.count("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;") == 2


def test_log_finding_renders():
    page = render_html(_report([], lines=14, logs=[_log_finding()]))
    assert 'Log lines</th><td>14</td><td>1</td><td>13</td><td>1</td>' in page
    assert '<th scope="row">7<br>id demo-07</th>' in page
    assert '<code class="evidence">key=demo****</code>' in page
    assert "<strong>Why HIGH:</strong> Demo reason." in page
    assert "Rotate demo." in page


def test_log_finding_without_id():
    page = render_html(_report([], lines=14, logs=[_log_finding(id=None)]))
    assert '<th scope="row">7</th>' in page
    assert "None" not in page


def test_no_log_findings():
    assert "1 log line scanned, no risks found." in render_html(_report([], lines=1))


def test_zero_log_lines():
    page = render_html(_report([]))
    assert "The log file had no lines" in page
    assert "no risks found" not in page
