from scanner.report import render_html

PAYLOAD = '<script>alert("x")</script>'


def _report(buckets, **summary):
    return {
        "generated_at": "2026-01-01T00:00:00+00:00",
        "summary": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0} | summary,
        "buckets": buckets,
    }


def _bucket(name, *messages):
    findings = [
        {"rule": "demo-rule", "severity": "HIGH", "message": m, "recommendation": "Fix demo."}
        for m in messages
    ]
    return {"name": name, "status": "FINDINGS" if findings else "OK", "findings": findings}


def test_scan_values_are_escaped():
    page = render_html(_report([_bucket(PAYLOAD, PAYLOAD)], HIGH=1))
    assert "<script" not in page
    assert page.count("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;") == 2


def test_buckets_and_summary_render():
    buckets = [_bucket("demo-clean"), _bucket("demo-open", "First.", "Second.")]
    page = render_html(_report(buckets, HIGH=2))
    assert "2 buckets reviewed, 1 with findings" in page
    assert "No misconfigurations found" in page
    assert 'rowspan="2">demo-open</th>' in page
    assert page.count("Fix demo.") == 2
    assert ">HIGH</span><strong>2</strong>" in page
    assert ">LOW</span><strong>0</strong>" in page


def test_no_buckets():
    page = render_html(_report([]))
    assert "contains no buckets" in page
    assert "<table" not in page
