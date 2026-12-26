# Project: S3 + logs sensitive scanner

## Goal
Python tool that (1) audits S3 bucket configurations from a JSON export and
(2) detects risks and sensitive data in JSONL logs, and generates a report
(JSON + HTML). It is the solution to a technical hiring challenge for a
Cybersecurity Engineer role: it will be run and explained live.

## Case context
Internal app "Field Desk" at a ticket sales company. An MCP server reads and
writes settlement files in S3 and generates its own logs.
Inputs: buckets.json and mcp.jsonl (never pushed to the repo as is).

## Requirements
- Per bucket: OK or a list of misconfigurations, each with a severity and a
  recommended action. Generic rules, not tailored to these 5 buckets:
  Block Public Access, encryption according to sensitivity (SSE-KMS for
  sensitive buckets), mandatory TLS (beware of inverted conditions), principal
  "*" with weak conditions, KMS keys and principals with access, missing policies.
- Logs: detect secrets in environment variables, Bearer/JWT tokens, presigned
  URLs with a signature, access keys. Avoid false positives (lines containing
  the word "password" that are not secrets).
- The report never prints a full secret: always masked.
- Exit code 0 by default; optional flag --fail-on <severity>.

## Working rules
- Never commit real data or secrets; use made-up fixtures.
- Short branches + Pull Request to main. One piece per PR: code + its test.
- CI in GitHub Actions: ruff and pytest.
- Minimalism (ponytail): stdlib first, no unnecessary frameworks.
- Scope: what the challenge asks for. Frontend = static HTML report.
  Terraform/AWS is an optional later POC, only if I ask for it.

## Orchestration
You are the orchestrator. Plan, split and delegate:
- Logic, rules and tests -> backend-dev
- HTML report -> frontend-dev
- Terraform infra -> terraform-infra (only on request)
- README and docs -> docs-writer
- External information -> web-researcher
Delegate bounded tasks with clear acceptance criteria, review what they return
and do not repeat their work. Do trivial tasks yourself directly.

## Definition of done
Runs with a single command, generates the report, tests and lint are green,
the README is clear, and I can explain every decision.
