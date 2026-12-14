# Team / Hosted Deployment (v0.7.0)

Vibe Coding QA supports a **single-team, self-hosted deployment** behind your own HTTPS
reverse proxy. Multi-tenant SaaS isolation, billing and SSO are not included in this release.

## Security requirements

The dashboard is a local-first tool. Exposing it changes the threat model, so the server
refuses to start in an exposed configuration until authentication is configured:

1. **Always terminate TLS** at a reverse proxy or platform ingress. Never serve plain HTTP to
   users on the internet.
2. **Always configure authentication**: either at least one owner account in the database or
   the legacy operator credential `VCQA_BASIC_AUTH='user:strong-password'`.
3. Set `VCQA_ALLOW_REMOTE=1` when the service is exposed through a proxy, tunnel or container
   platform — including when the backend binds to `127.0.0.1`. The flag also allows HTTPS
   non-localhost CORS origins.
4. Set `VCQA_TRUST_PROXY=1` only when a reverse proxy you control overwrites
   `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host`. Without it, forwarded headers
   are ignored for client IP, cookie security and same-origin checks.
5. Restrict `VCQA_ALLOWED_REPO_ROOTS` to directories the service is allowed to scan.

The server fails closed: if exposed mode detects open (unauthenticated) mode at runtime, data
API requests receive `503 setup_required` instead of being served.

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `VCQA_DASHBOARD_HOST` | `127.0.0.1` | Bind address. Non-loopback requires `VCQA_ALLOW_REMOTE=1`. |
| `VCQA_DASHBOARD_PORT` | `8756` | Listen port. |
| `VCQA_DASHBOARD_DB` | `~/.vibe-coding-qa/vcqa.sqlite3` | SQLite path; use a persistent volume in containers. |
| `VCQA_ALLOW_REMOTE` | off | Opt in to exposed mode; requires authentication. |
| `VCQA_TRUST_PROXY` | off | Trust reverse-proxy forwarded headers. |
| `VCQA_BASIC_AUTH` | unset | `user:password` operator credential for bootstrap/legacy access. |
| `VCQA_DASHBOARD_CORS` | localhost origins | Comma-separated origins for a separate HTTPS frontend. |
| `VCQA_ALLOWED_REPO_ROOTS` | home + project | OS-path-separated allowed repository roots. |
| `VCQA_NO_BROWSER` | unset | Set `1` on servers so the launcher does not open a browser. |

See the main README for AI, OSV and test-execution settings.

## Recommended topology

```
browser ──HTTPS──► reverse proxy (Caddy/nginx/ingress) ──HTTP──► 127.0.0.1:8756
                                     │
                       X-Forwarded-Proto: https
                       X-Forwarded-Host: app.example.com
```

Example Caddyfile:

```caddyfile
app.example.com {
    reverse_proxy 127.0.0.1:8756
}
```

Start the service with a persistent database and explicit exposure settings:

```bash
export VCQA_DASHBOARD_DB=/var/lib/vcqa/vcqa.sqlite3
export VCQA_ALLOW_REMOTE=1
export VCQA_TRUST_PROXY=1
export VCQA_NO_BROWSER=1
export VCQA_ALLOWED_REPO_ROOTS=/srv/repositories
vibe-coding-qa
```

For containers, bind the container to `0.0.0.0` (`VCQA_DASHBOARD_HOST=0.0.0.0`) and let the
platform ingress terminate TLS. SQLite is single-instance: run one replica and mount a
persistent volume for the database.

## First-run bootstrap (owner account)

An exposed instance cannot be claimed anonymously. Two supported paths:

**A. Bootstrap with an operator credential, then remove it**

1. Start once with a strong temporary credential:
   `VCQA_BASIC_AUTH='bootstrap:use-a-long-random-password'` and the exposure variables above.
2. Create the first owner account through the API (HTTP Basic is accepted for this step):

   ```bash
   curl -u 'bootstrap:use-a-long-random-password' \
     -H 'Content-Type: application/json' \
     -d '{"username":"owner","password":"a-long-owner-password"}' \
     https://app.example.com/api/auth/setup
   ```

3. Remove `VCQA_BASIC_AUTH` and restart. The instance is now in account mode; sign in through
   the dashboard login screen.

**B. Prepare the database locally**

Create the owner with the same `VCQA_DASHBOARD_DB` path on a local run, stop the local server,
then deploy the database file with the service.

## Operations

- **Backups:** stop the service or use SQLite's online backup, then copy the database file.
- **Upgrades:** install the new wheel, restart, and verify `/api/health` plus a scan.
- **Logs:** run uvicorn behind your process manager; do not log credentials or AI keys.
- **Network scope:** scanning local repository paths is allowlist-based; the Security Lab
  worker stays a separate service. Keep outbound filtering in place.
- **Limitations:** single team/instance, SQLite, no SSO, no billing, no multi-tenant data
  isolation yet. Do not offer this deployment as a multi-tenant hosted service.
