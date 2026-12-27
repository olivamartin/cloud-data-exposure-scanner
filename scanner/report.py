from datetime import UTC, datetime
from html import escape

from scanner.bucket_rules import SEVERITIES, audit_bucket, hardening, priority


def build_report(buckets):
    results = []
    for bucket in buckets:
        findings = audit_bucket(bucket)
        status = "FINDINGS" if findings else "OK"
        results.append({
            "name": bucket["name"],
            "status": status,
            "findings": findings,
            "hardening": hardening(bucket),
        })
    # Buckets follow the priority of their worst finding; OK buckets go last.
    results.sort(key=lambda r: priority(r["findings"][0]) if r["findings"] else (len(SEVERITIES),))
    severities = [f["severity"] for result in results for f in result["findings"]]
    return {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "summary": {severity: severities.count(severity) for severity in SEVERITIES},
        "buckets": results,
    }


STYLE = """
body { margin: 0 auto; max-width: 90rem; padding: 1.5rem; background: #fff; color: #1a1a1a;
  font: 1rem/1.5 system-ui, sans-serif; }
ul.summary { display: flex; flex-wrap: wrap; gap: .75rem; padding: 0; list-style: none; }
ul.summary li { min-width: 8rem; padding: .5rem 1rem; border: 1px solid #767676; }
ul.summary strong { display: block; font-size: 1.75rem; }
.scroll { overflow-x: auto; }
table { width: 100%; min-width: 48rem; border-collapse: collapse; }
caption { text-align: left; padding-bottom: .5rem; }
th, td { border: 1px solid #767676; padding: .5rem .75rem; text-align: left; vertical-align: top;
  overflow-wrap: anywhere; }
thead th { background: #eee; overflow-wrap: normal; }
tbody th { width: 18%; }
tbody { border-top: 3px solid #1a1a1a; }
.status, .severity { font-weight: 700; white-space: nowrap; overflow-wrap: normal; }
.CRITICAL { color: #8b0000; }
.HIGH { color: #9c3600; }
.MEDIUM { color: #6b5300; }
.LOW { color: #1f4e79; }
.OK { color: #1a5e20; }
code { font-size: .9em; }
@media print {
  body { max-width: none; padding: 0; font-size: 10pt; }
  .scroll { overflow: visible; }
  table { min-width: 0; }
  tr { break-inside: avoid; }
}
"""


def _bucket_rows(bucket):
    findings = bucket["findings"]
    span = max(len(findings), 1)
    status = escape(bucket["status"])
    head = (
        f'<th scope="rowgroup" rowspan="{span}">{escape(bucket["name"])}</th>'
        f'<td class="status {status}" rowspan="{span}">{status}</td>'
    )
    tail = f'<td rowspan="{span}">{escape(bucket["hardening"])}</td>'
    cells = [
        f'<td class="severity {escape(f["severity"])}">{escape(f["severity"])}</td>'
        f"<td><code>{escape(f['rule'])}</code><br>{escape(f['message'])}"
        f"<br><strong>Why {escape(f['severity'])}:</strong> {escape(f['why'])}</td>"
        f"<td>{escape(f['recommendation'])}</td>"
        for f in findings
    ] or ['<td colspan="3">No misconfigurations found</td>']
    rows = [f"<tr>{head}{cells[0]}{tail}</tr>", *(f"<tr>{cell}</tr>" for cell in cells[1:])]
    return "<tbody>\n" + "\n".join(rows) + "\n</tbody>"


def render_html(report):
    """Return the report as one self-contained HTML page. Every report value is escaped."""
    buckets = report["buckets"]
    reviewed = f"{len(buckets)} bucket{'' if len(buckets) == 1 else 's'} reviewed"
    with_findings = sum(1 for bucket in buckets if bucket["findings"])
    counts = "\n".join(
        f'<li><span class="severity {escape(severity)}">{escape(severity)}</span>'
        f"<strong>{escape(str(count))}</strong></li>"
        for severity, count in report["summary"].items()
    )
    if buckets:
        body = "\n".join(_bucket_rows(bucket) for bucket in buckets)
        table = f"""<div class="scroll" role="region" aria-label="Bucket findings" tabindex="0">
<table>
<caption>Configuration findings per bucket, most severe first</caption>
<thead>
<tr><th scope="col">Bucket</th><th scope="col">Status</th><th scope="col">Severity</th>
<th scope="col">Finding</th><th scope="col">Recommended action</th><th scope="col">Hardening</th></tr>
</thead>
{body}
</table>
</div>"""
    else:
        table = "<p>The export contains no buckets, so there is nothing to report.</p>"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>S3 security report</title>
<style>{STYLE}</style>
</head>
<body>
<main>
<h1>S3 security report</h1>
<p>Generated <time datetime="{escape(report["generated_at"])}">{escape(report["generated_at"])}</time></p>
<p>{reviewed}, {with_findings} with findings</p>
<h2>Findings by severity</h2>
<ul class="summary">
{counts}
</ul>
<h2>Buckets</h2>
{table}
</main>
</body>
</html>
"""
