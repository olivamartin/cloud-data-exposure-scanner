# cloud-data-exposure-scanner

Audits S3 bucket configurations from a JSON export and finds secrets in MCP logs written as JSON Lines.
It writes one report as JSON and as a static HTML page. It uses only the Python standard library.

## Run it

You need Python 3.12 or newer and nothing else. There are no dependencies (`requirements.txt` is empty),
so no virtual environment is needed.

Create a `data` folder in the repository root and put the two input files in it. Then run this from the root:

```bash
python3 -m scanner data/buckets.json data/mcp.jsonl
```

On Windows, use `python` or `py` instead of `python3`. The files can be in any other folder: just change the paths.

The scanner writes `report.json` and `report.html` to the current directory. It overwrites older ones.

Exit codes:

- `0`: the scan ran, even if it found risks. This is on purpose: the scanner reports and does not block a pipeline.
- `2`: the buckets file or the logs file cannot be read, or the buckets file has the wrong shape.

The input files and the reports are git-ignored (`buckets.json`, `mcp.jsonl`, `report.json`, `report.html`),
because they can hold sensitive data. Only these exact names are ignored.

Input shape: `buckets.json` is an object with a `buckets` list. Each bucket needs a non-empty string `name`.
The rules read these fields: `policy`, `public_access_block`, `encryption` (`type`, `key_id`),
`tags.sensitive`, `cloudfront_origin`, `key_policy_decrypt_principals`.
`mcp.jsonl` has one JSON object per line. Blank lines are skipped. A line that is not a JSON object
is still scanned as text.

## What the report contains

- **Overview**: buckets and log lines analyzed, how many of each have findings, and the finding counts.
- **Bucket findings**: each bucket is `OK` or `FINDINGS`. Each finding has a severity, a rule id, a message,
  a "why" and a recommended action. Buckets are sorted by their worst finding. `OK` buckets come last.
- **Hardening**: advice per bucket, marked "Applies", "Not needed" or "Already in place".
  It is not a finding and has no severity.
- **Log findings**: line number, record id, severity, rule, masked evidence, "why" and action.
  Most severe first.
- **What this scan cannot see**: the limits listed below.

`report.json` holds the same findings, severity totals and limits. The overview counts are only in the HTML page.

## Bucket checks

"Sensitive" means the bucket is not tagged `sensitive: false`. A missing tag counts as sensitive.
"Not sensitive" buckets get lower severities where the table says so.

| Rule | What it detects | Severity |
|---|---|---|
| `sensitive-cloudfront` | A sensitive bucket is the origin of a CloudFront distribution. | HIGH |
| `block-public-access` | One or more of the four Block Public Access settings are off. | HIGH, LOW if not sensitive |
| `missing-policy` | No bucket policy, or it is empty or unreadable, so plain HTTP is accepted. | HIGH, MEDIUM if not sensitive |
| `tls-inverted` | An `aws:SecureTransport` condition is backwards: it blocks HTTPS or grants HTTP. | HIGH |
| `tls` | HTTPS is required for the objects but not the bucket (LOW). Or required for the bucket but not all objects, or by no statement (HIGH, MEDIUM if not sensitive). | LOW, HIGH, MEDIUM |
| `public-principal` | An Allow statement for everyone (`*`) without a strong limit. See the table below. | CRITICAL, HIGH, MEDIUM, LOW |
| `encryption` | Default encryption is missing or unknown (HIGH, MEDIUM if not sensitive). On a sensitive bucket: SSE-S3 instead of KMS, or a KMS key that is missing or AWS managed (MEDIUM). | HIGH, MEDIUM |
| `kms-access` | Key policy problems. See the notes below. | CRITICAL, HIGH, MEDIUM, LOW |

`public-principal` severity, by statement:

| Statement | Severity |
|---|---|
| No condition, `RestrictPublicBuckets` off | CRITICAL |
| No condition, `RestrictPublicBuckets` on | HIGH (MEDIUM if not sensitive) |
| Only an `aws:SourceArn` condition | MEDIUM |
| Other conditions that do not pin a value | HIGH |
| Read-only (`s3:Get*`, `s3:List*`) on a not sensitive bucket | LOW |

A statement that pins `aws:PrincipalOrgID`, `aws:PrincipalAccount`, `aws:PrincipalArn`, `aws:SourceVpc`
or `aws:SourceVpce` to exact values is not flagged.

`kms-access` severity:

- Everyone (`*`) can decrypt: CRITICAL if outsiders can also reach the files, otherwise HIGH.
  Always MEDIUM if the bucket is not sensitive.
- The account root, or a 12-digit account id, can decrypt: MEDIUM.
- A principal can decrypt but the bucket policy gives it no access: MEDIUM.
- Nobody can decrypt, or the principal list is missing or unreadable: LOW.

## Log checks

| Rule | Severity | What it detects |
|---|---|---|
| `secret-assignment` | CRITICAL | A secret value assigned to a name, as a JSON field or as `NAME=value` in text. The name must end in PASSWORD, PASSWD, _PWD, SECRET, TOKEN, API_KEY, ACCESS_KEY, PRIVATE_KEY or CREDENTIAL(S), in any case. Empty, null or already masked values are ignored. |
| `url-password` | CRITICAL | A password inside a URL, such as `postgres://user:pass@host`. |
| `private-key` | CRITICAL | A PEM private key block (`BEGIN ... PRIVATE KEY`) with its content. |
| `basic-auth` | CRITICAL | An `Authorization: Basic` header. Its base64 value holds the user and password. |
| `bearer-token` | HIGH | A Bearer token of 16 or more characters that contains a digit, or a JWT (three dot-separated parts, the first starting with `eyJ`). |
| `presigned-url` | HIGH | An S3 presigned URL signature (`X-Amz-Signature`, or the older `Signature` with `AWSAccessKeyId`). After `GET` or `presign get`, the message says download. After `PUT` or `presign put`, it says upload and possible tampering. The severity is HIGH in both cases. |
| `access-key-id` | MEDIUM (`AKIA`), LOW (`ASIA`) | An IAM access key id. `AKIA` is long-term and `ASIA` is temporary. The id alone gives no access. |
| `unreadable-line` | LOW | A line that is not a JSON object. Its raw text is still scanned. |

Every detected secret is masked in the report, including in messages and recommendations.
Only a fixed type marker stays visible: `AKIA`, `ASIA` or `eyJ`. It is the same for every secret of that type,
so it says what leaked without revealing any of it. Everything else, passwords included, shows only `****`.

Lines that only mention "password", such as `password reset requested`, are intentionally not flagged.
The scanner looks for a name with a value (an assignment, a header or a URL), not for the word alone,
to avoid false positives.

## How severity is decided

- **Sensitivity.** A bucket is sensitive unless its `tags.sensitive` is `false`. A missing tag is not proof
  of harmless data, so it counts as sensitive.
- **Public policy.** An open policy is CRITICAL only when `RestrictPublicBuckets` is off, because then
  nothing in the export stops the public from using it. With that setting on, AWS limits public policies to the owner's
  account and AWS services, so the finding is lower.
- **KMS.** An open key is CRITICAL only when outsiders can also reach the files. That means an open bucket
  policy with `RestrictPublicBuckets` off, or a CloudFront origin. Otherwise the key is the problem, and the
  severity is lower.
- **Missing evidence.** The export has no ACLs, CloudFront settings or IAM policies, so exposure through them
  can be neither confirmed nor ruled out. Those findings are HIGH and say when to escalate. Escalate
  `block-public-access` if an ACL grants public access. Escalate `sensitive-cloudfront` if the distribution
  serves the files publicly.
- **Why.** Every finding has a short "why" that explains its severity.

## Example

Excerpts from a report built from made-up data. Fields are trimmed.

Bucket finding in `report.json`:

```json
{
  "name": "demo-reports",
  "status": "FINDINGS",
  "findings": [
    {
      "rule": "encryption",
      "severity": "MEDIUM",
      "message": "Sensitive bucket uses SSE-S3 instead of KMS.",
      "why": "The files are encrypted, but anyone allowed to read them gets them decrypted: there is no separate key permission.",
      "recommendation": "Use SSE-KMS with a customer managed key, and let only the roles that need the files decrypt."
    }
  ]
}
```

Log finding in `report.json`:

```json
{
  "line": 2,
  "id": "d2",
  "rule": "secret-assignment",
  "severity": "CRITICAL",
  "message": "Secret value assigned to DEMO_PASSWORD is written to the log.",
  "why": "Anyone who can read the log can use this credential, normally until someone changes it.",
  "recommendation": "Rotate DEMO_PASSWORD, stop writing environment variables to logs and keep it in a secrets manager.",
  "evidence": "env DEMO_PASSWORD=**** host=demo-1"
}
```

## Known limits

- The export has no bucket or object ACLs, CloudFront distribution settings or IAM policies. Exposure through
  them is not seen. The report lists this.
- The log scanner does not detect:
  - passwords after a command option, such as `--password value`;
  - passwords after a colon in plain text, such as `password: value`;
  - an AWS secret access key on its own, without a name: it is just 40 characters, so a pattern for it would
    flag many harmless values;
  - secrets with an unknown name or format.

## Possible extensions

- An optional `--fail-on <severity>` flag, for teams that want a CI job to fail on findings.
- Scheduled scans on AWS, deployed with Terraform, with alerts by email, Slack or Microsoft Teams.

## Development

```bash
pip install ruff pytest
ruff check .
python -m pytest
```

CI (`.github/workflows/ci.yml`) runs `ruff check .` and `python -m pytest` on every pull request to `main`
and on every push to `main`.

Bucket rules are in `scanner/bucket_rules.py`, log rules in `scanner/log_rules.py`,
and the report output in `scanner/report.py`.
