# Commercial Readiness Review — Vibe Coding QA

**Date:** 2026-12-14
**Scope:** repository `vibe-coding-qa` v0.6.0, working tree on `main` (32 files uncommitted before this review).
**Bottom line:** the engine and security posture are solid and verified; the product is **not yet sellable at scale** because there is no hosted/team deployment path, no billing/plans, no legal/GTM assets, and no release pipeline. Those are business-system gaps, not scanner-quality gaps.

## 1. Verified baseline (evidence)

| Check | Result |
|---|---|
| Unit tests (`python -m unittest discover -s tests -p "test_*.py"`) | **262 passed, 12 skipped** in 159 s (skips are Docker/env-gated) |
| Frontend typecheck / lint / build | typecheck **pass**, lint **0 errors** (10 warnings), production **build pass** after the fix below |
| Self-scan (`gate --repo . --no-execution`) | **98.66/100**, decision `NOT VERIFIED` (tests deliberately not executed — correct behavior) |
| Version consistency | `pyproject.toml`, `vibe_coding_qa`, `dashboard.backend` all **0.6.0** |
| Security design | loopback-only bind, CSP/CSRF same-origin guard, server-side revocable sessions, RBAC, audit log, repo-root allowlist, secret redaction, sandboxed Docker tests |
| Distribution artifacts | `dist/` contains only stale **0.5.1** wheel/sdist (source is 0.6.0) |
| License | **No LICENSE file in repository** |
| Hosted/team use | `create_app()` raises unless host is loopback; CORS only accepts localhost origins |
| Billing / plans / quotas | none (grep found no billing, subscription, pricing, tenant, quota code) |
| README-declared missing features | ZIP intake, GitHub App/PR/CI integration, SARIF export, server-side PDF, Reality Engine runner, release centre |

## 2. Fixed during this review

1. **Frontend build blocker** — `dashboard/frontend/src/pages/finding-detail.tsx` used `AiReviewMetadata` without defining it, so `npm run typecheck` and the production build failed. Added a typed `AiReviewMetadata` component that renders task id, confidence, status, execution mode, evidence used and limitations. Typecheck/lint/build now pass.
2. **Windows workspace permissions** — the sandbox could not grant write access to the workspace root. Repaired with the bundled ACL tool (added current user's full control, verified; report and rollback command in `D:\my projects\vibe-coding-acl-recovery\`).

## 3. Gaps blocking scale (ranked)

### Critical — no way to charge or serve teams
1. **Hosted / team deployment is deliberately blocked.** `dashboard/backend/main.py` rejects any non-loopback bind and CORS rejects non-localhost origins. The account/session/RBAC layer already exists, but a company cannot deploy this for a team or as SaaS without SSH tunnels or per-user laptops. This caps revenue at individual local installs.
2. **No commercial layer.** No plans, entitlements, quotas, trials, checkout, invoicing, or license keys. Free usage and paid usage are indistinguishable.
3. **No legal packaging.** No LICENSE/EULA, terms of service, privacy policy, DPA or security whitepaper. Enterprise buyers and payment processors require these before purchase.

### High — buyers expect these before paying
4. **Release pipeline doesn't exist.** No CI publish workflow, no signed/tagged release, no PyPI package; README tells users to install a 0.6.0 wheel that isn't built. `dist/` is stale at 0.5.1 and gitignored.
5. **Missing CI/developer-workflow integrations** already named as limitations: GitHub App / PR checks, SARIF export, ZIP intake, server-side PDF, release centre. Buyers expect findings in their PR and Security tab, not only in a local dashboard.
6. **Uncommitted working tree.** 32 modified files on `main`; nothing is a reproducible release candidate yet.

### Medium — needed to operate a business
7. No product analytics/usage telemetry (privacy-respecting, opt-in) to measure activation and retention; no onboarding flow/demo data; no support channel or SLA; no marketing site/pricing page.
8. No team multi-tenancy in the data model (single-user SQLite). SaaS needs per-organization isolation (or a documented single-tenant-per-instance model).

## 4. Realistic path to a multi-million-dollar business

The code is the asset; revenue comes from **distribution × paid offer × trust**. A credible sequence:

- **Phase 0 (1–2 weeks):** ship 0.6.0 — commit, tag, build wheel, GitHub release, PyPI trusted publishing, LICENSE/EULA + privacy/terms.
- **Phase 1 (2–4 weeks):** unlock paid usage — secure remote/team mode (opt-in bind only with accounts mode + HTTPS behind a reverse proxy, non-localhost CORS allowlist), pricing page, Stripe checkout + entitlement middleware (free / pro / team), per-seat or per-repo quotas.
- **Phase 2 (4–8 weeks):** meet buyers where they work — GitHub Action + SARIF export + PR status checks, ZIP upload, server-side PDF, org/team isolation.
- **Phase 3 (8–12 weeks):** sell to 10 design-partner teams, measure activation/retention, iterate pricing. Willingness-to-pay must be validated with real customers; no price point here is validated by evidence.

Recommended commercial shape (to be validated, not assumed): **open-core** — free local scanner/engine builds trust and distribution; paid **Team/Cloud** tier sells hosted dashboards, CI gating, SSO/audit and support.

## 5. Decisions needed from the owner

1. Business model: hosted SaaS, self-hosted license, or open-core (both)?
2. First build priority: team/hosted mode, billing + pricing, or CI/SARIF integration.
3. May I commit the current working tree and build the 0.6.0 release artifacts?
