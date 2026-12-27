from datetime import UTC, datetime
from html import escape

from scanner.bucket_rules import (
    HARDENING,
    SEVERITIES,
    audit_bucket,
    hardening,
    priority,
)

LIMITS = (
    "Bucket and object ACLs are not in the export: a bucket without Block Public Access could already be public.",
    "CloudFront distribution settings are not in the export: it does not show who can open the files it serves.",
    "IAM policies are not in the export: other roles could have access that the bucket policy does not show.",
    "Logs are checked for known secret names and formats: a secret in any other form is not detected.",
)


def build_report(buckets, logs):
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
    return {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "summary": {
            "buckets": _count_severities(f for result in results for f in result["findings"]),
            "logs": _count_severities(logs["findings"]),
        },
        "limits": list(LIMITS),
        "hardening": HARDENING,
        "buckets": results,
        "logs": logs,
    }


def _count_severities(findings):
    severities = [f["severity"] for f in findings]
    return {severity: severities.count(severity) for severity in SEVERITIES}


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
table.overview { width: auto; min-width: 0; }
table.overview tbody th { width: auto; }
.overview td { text-align: right; }
.status, .severity { font-weight: 700; white-space: nowrap; overflow-wrap: normal; }
.CRITICAL { color: #8b0000; }
.HIGH { color: #9c3600; }
.MEDIUM { color: #6b5300; }
.LOW { color: #1f4e79; }
.OK { color: #1a5e20; }
.FINDINGS { color: #86194b; }
code { font-size: .9em; }
.evidence { display: block; margin-top: .5rem; padding: .25rem .5rem; background: #f4f4f4;
  border: 1px solid #767676; white-space: pre-wrap; }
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


def _count(number, noun):
    return f"{escape(str(number))} {noun}{'' if number == 1 else 's'}"


def _summary(counts):
    items = "\n".join(
        f'<li><span class="severity {escape(severity)}">{escape(severity)}</span>'
        f"<strong>{escape(str(count))}</strong></li>"
        for severity, count in counts.items()
    )
    return f'<ul class="summary">\n{items}\n</ul>'


def _overview(buckets, logs):
    scanned = logs["lines_scanned"]
    affected = sum(1 for bucket in buckets if bucket["findings"])
    lines = len({finding["line"] for finding in logs["findings"]})
    rows = (
        ("Buckets", len(buckets), affected, sum(len(bucket["findings"]) for bucket in buckets)),
        ("Log lines", scanned, lines, len(logs["findings"])),
    )
    body = "\n".join(
        f'<tr><th scope="row">{name}</th><td>{total}</td><td>{found}</td><td>{total - found}</td>'
        f"<td>{findings}</td></tr>"
        for name, total, found, findings in rows
    )
    return f"""<table class="overview">
<thead>
<tr><th scope="col">Analyzed</th><th scope="col">Total</th><th scope="col">With findings</th>
<th scope="col">Without findings</th><th scope="col">Findings</th></tr>
</thead>
<tbody>
{body}
</tbody>
</table>"""


def _log_row(finding):
    line = escape(str(finding["line"]))
    if finding["id"] is not None:
        line += f"<br>id {escape(str(finding['id']))}"
    severity = escape(finding["severity"])
    return (
        f'<tr><th scope="row">{line}</th>'
        f'<td class="severity {severity}">{severity}</td>'
        f"<td><code>{escape(finding['rule'])}</code><br>{escape(finding['message'])}"
        f"<br><strong>Why {severity}:</strong> {escape(finding['why'])}"
        f'<code class="evidence">{escape(finding["evidence"])}</code></td>'
        f"<td>{escape(finding['recommendation'])}</td></tr>"
    )


def _logs_section(logs):
    scanned = logs["lines_scanned"]
    if not scanned:
        return "<p>The log file had no lines, so no log content was checked.</p>"
    if not logs["findings"]:
        return f"<p>{_count(scanned, 'log line')} scanned, no risks found.</p>"
    rows = "\n".join(_log_row(finding) for finding in logs["findings"])
    return f"""<div class="scroll" role="region" aria-label="Log findings" tabindex="0">
<table>
<caption>Risks and sensitive data found in the logs, most severe first</caption>
<thead>
<tr><th scope="col">Line</th><th scope="col">Severity</th>
<th scope="col">Finding</th><th scope="col">Recommended action</th></tr>
</thead>
<tbody>
{rows}
</tbody>
</table>
</div>"""


def render_html(report):
    """Return the report as one self-contained HTML page. Every report value is escaped."""
    buckets = report["buckets"]
    logs = report["logs"]
    limits = "\n".join(f"<li>{escape(limit)}</li>" for limit in report["limits"])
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
<title>S3 and log security report</title>
<style>{STYLE}</style>
</head>
<body>
<main>
<h1>S3 and log security report</h1>
<p>Generated <time datetime="{escape(report["generated_at"])}">{escape(report["generated_at"])}</time></p>
<h2>Overview</h2>
{_overview(buckets, logs)}
<h2>What this scan cannot see</h2>
<ul>
{limits}
</ul>
<h2>Bucket findings</h2>
{_summary(report["summary"]["buckets"])}
{table}
<p><strong>Hardening:</strong> {escape(report["hardening"])}</p>
<h2>Log findings</h2>
{_summary(report["summary"]["logs"])}
{_logs_section(logs)}
</main>
</body>
</html>
"""
