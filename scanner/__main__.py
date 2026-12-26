import argparse
import json
from pathlib import Path

from scanner.bucket_rules import load_buckets
from scanner.report import build_report, render_html


def main(argv=None):
    parser = argparse.ArgumentParser(prog="scanner", description="Audit S3 bucket configurations.")
    parser.add_argument("buckets", help="path to the buckets JSON export")
    args = parser.parse_args(argv)
    try:
        buckets = load_buckets(args.buckets)
    except (OSError, ValueError) as error:
        parser.error(f"cannot read {args.buckets}: {error}")

    report = build_report(buckets)
    for bucket in report["buckets"]:
        print(f"{bucket['name']}: {'' if bucket['findings'] else 'OK'}".rstrip())
        for f in bucket["findings"]:
            print(f"  [{f['severity']}] {f['rule']}: {f['message']}")
            print(f"    Action: {f['recommendation']}")

    Path("report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    Path("report.html").write_text(render_html(report), encoding="utf-8")
    print("\nReport written to report.json and report.html")


if __name__ == "__main__":
    main()
