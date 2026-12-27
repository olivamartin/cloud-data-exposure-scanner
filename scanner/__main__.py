import argparse
import json
from pathlib import Path

from scanner.bucket_rules import load_buckets
from scanner.log_rules import scan_logs
from scanner.report import build_report, render_html


def main(argv=None):
    parser = argparse.ArgumentParser(prog="scanner", description="Audit S3 bucket configurations and MCP logs.")
    parser.add_argument("buckets", help="path to the buckets JSON export")
    parser.add_argument("logs", help="path to the MCP logs in JSONL format")
    args = parser.parse_args(argv)
    try:
        buckets = load_buckets(args.buckets)
    except (OSError, ValueError) as error:
        parser.error(f"cannot read {args.buckets}: {error}")
    try:
        logs = scan_logs(args.logs)
    except OSError as error:
        parser.error(f"cannot read {args.logs}: {error}")

    report = build_report(buckets, logs)
    Path("report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    Path("report.html").write_text(render_html(report), encoding="utf-8")
    print("Report written to report.json and report.html")


if __name__ == "__main__":
    main()
