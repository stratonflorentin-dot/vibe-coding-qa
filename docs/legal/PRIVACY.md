# Privacy Policy (DRAFT)

> **DRAFT — not legal advice.** Replace `[BRACKETED]` placeholders, confirm the actual data flows,
> and obtain qualified counsel review before launch. Do not publish until every claim is verified.

## Who we are

`[COMPANY LEGAL NAME]`, `[ADDRESS]`, contact `[PRIVACY EMAIL]`.

## Summary

- **Community edition (local):** runs on your machine. Scan data and the SQLite database stay on
  your host unless you explicitly configure an external AI provider or a Security Lab worker.
- **Hosted Team/Cloud:** we process account data, repository metadata, source code needed for your
  scans, and scan results to provide the service.

## Data we collect (hosted)

| Category | Examples | Purpose |
|---|---|---|
| Account data | name, email, hashed password, organization, role | authentication, billing, support |
| Repository data | repository URLs, commit metadata, files needed for analysis | performing requested scans |
| Scan results | findings, reports, AI task metadata | delivering the service, history |
| Usage data | login/session events, feature usage, error logs | security, reliability, improvement |
| Billing data | plan, invoices; card data handled by `[PAYMENT PROCESSOR]` | payments |

## Legal bases and retention

`[SPECIFY LAWFUL BASES PER JURISDICTION]`. Retain data while the account is active and for
`[N]` days after deletion, except where law requires longer retention.

## Sharing and AI

We share data with sub-processors listed at `[URL]`. When an AI feature is enabled, scan context is
sent to the configured provider only as needed for the requested task; secrets are redacted first.

## Security

We use access controls, encryption in transit, and audit logging. No system is perfectly secure;
report concerns to `[SECURITY EMAIL]`.

## Your rights

Subject to applicable law, you may request access, correction, export or deletion of personal data
by contacting `[PRIVACY EMAIL]`. You may also complain to your data-protection authority, including
the `[RELEVANT AUTHORITY]` where applicable.
