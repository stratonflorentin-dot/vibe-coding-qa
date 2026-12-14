# Open-core Packaging, Pricing and Go-to-Market Plan

> **Status:** business hypothesis for validation, not a launch announcement. Billing is not yet
> implemented. Prices are targets to test with 10 design-partner teams before publishing.

## Positioning

Vibe Coding QA is an evidence-based quality and security intelligence tool for AI-assisted code:
deterministic scanners, file-and-line findings, a release gate, and human-reviewed fixes — with AI
as advisory only. The wedge is **local-first trust**: source code stays on the customer's machine
unless they opt into a hosted or AI feature.

## Offer ladder

| Plan | Price (target) | For | Included | Status |
|---|---|---|---|---|
| **Community** | Free | Individual developers, open source | Local dashboard + CLI engine, static scanners, release gate, MIT license, community support | Available |
| **Pro** | $29 / user / month | Individual professionals | Hosted cloud dashboard, scan history, GitHub/CI gating, SARIF/PDF exports, AI reviews, priority support | Planned |
| **Team** | $79 / user / month | Product teams | Everything in Pro + organization accounts/RBAC, SSO/audit, automations, Security Lab orchestration, shared reports | Planned |
| **Enterprise** | Custom | Regulated / large organizations | Self-hosted deployment, DPA/security review, dedicated support, custom retention | Planned |

Pricing is an assumption. Test willingness to pay before investing in billing infrastructure.

## First 90 days

1. **Weeks 1–2 — release & trust:** ship v0.6.0 (tag, wheel, release notes), MIT LICENSE, SECURITY
   policy, draft legal pack; v0.7.0 adds opt-in exposed/team mode behind account auth + HTTPS
   reverse proxy, non-localhost CORS allowlist, and pricing/landing page.
2. **Weeks 2–4 — start charging:** confirm 3–5 teams will pay, then add checkout and entitlements;
   keep the exposed deployment documented as single-team until billing and isolation exist.
3. **Weeks 4–8 — meet buyers in their workflow:** GitHub Action, SARIF export, PR status checks,
   ZIP intake, server-side PDF, organization/team data isolation.
4. **Weeks 8–12 — validate:** onboard 10 design partners, instrument activation (first scan within
   24h, first gate decision, weekly active repos), interview 5 paying or churned users, then set
   prices.

## Channels

- GitHub releases, README, and the public repository (developer distribution).
- Content: "AI-generated code security checklist", Tanzania/Africa launch-readiness guides, and
  reproducible audits of open-source AI-built apps.
- Direct outreach: agencies and startups shipping AI-generated web apps who need a release gate.
- No paid acquisition until activation and retention are measured and a plan is proven.

## Metrics to instrument

Activation (install → first completed scan), time to first finding, weekly active repositories,
gate decisions per week, upgrade conversion from Community to paid, logo churn, and support load.

## Non-negotiables

- Secrets are never logged, returned to the browser, or sent to AI without explicit opt-in.
- The deterministic gate remains authoritative; AI never decides release.
- Legal documents are reviewed by qualified counsel before accepting payment or customer data.
