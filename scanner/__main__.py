import argparse

from scanner.bucket_rules import audit_bucket, load_buckets


def main(argv=None):
    parser = argparse.ArgumentParser(prog="scanner", description="Audit S3 bucket configurations.")
    parser.add_argument("buckets", help="path to the buckets JSON export")
    args = parser.parse_args(argv)
    try:
        buckets = load_buckets(args.buckets)
    except (OSError, ValueError) as error:
        parser.error(f"cannot read {args.buckets}: {error}")

    for bucket in buckets:
        findings = audit_bucket(bucket)
        print(f"{bucket['name']}: {'' if findings else 'OK'}".rstrip())
        for f in findings:
            print(f"  [{f['severity']}] {f['rule']}: {f['message']}")
            print(f"    Action: {f['recommendation']}")


if __name__ == "__main__":
    main()
