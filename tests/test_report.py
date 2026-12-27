from scanner.bucket_rules import BPA_SETTINGS
from scanner.report import build_report, render_html

PAYLOAD = '<script>alert("x")</script>'


def _report(buckets, **summary):
    return {
        "generated_at": "2026-01-01T00:00:00+00:00",
        "summary": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0} | summary,
        "buckets": buckets,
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


def test_scan_values_are_escaped():
    page = render_html(_report([_bucket(PAYLOAD, PAYLOAD)], HIGH=1))
    assert "<script" not in page
    assert page.count("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;") == 4


def test_buckets_and_summary_render():
    buckets = [_bucket("demo-clean"), _bucket("demo-open", "First.", "Second.")]
    page = render_html(_report(buckets, HIGH=2))
    assert "2 buckets reviewed, 1 with findings" in page
    assert "No misconfigurations found" in page
    assert 'rowspan="2">demo-open</th>' in page
    assert page.count("Fix demo.") == 2
    assert '<td rowspan="1">Harden demo-clean</td>' in page
    assert page.count("Harden demo-open") == 1
    assert "<strong>Why HIGH:</strong> Because First." in page
    assert ">HIGH</span><strong>2</strong>" in page
    assert ">LOW</span><strong>0</strong>" in page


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
    report = build_report([http, cdn, {"name": "demo-open"}, kms])
    names = [bucket["name"] for bucket in report["buckets"]]
    assert names == ["demo-critical", "demo-cdn", "demo-open", "demo-http"]


def test_no_buckets():
    page = render_html(_report([]))
    assert "contains no buckets" in page
    assert "<table" not in page
