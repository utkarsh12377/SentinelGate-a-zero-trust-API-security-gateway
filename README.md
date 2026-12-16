# SentinelGate

**Plug-in API security for student startups and small teams.**

SentinelGate is a zero-trust API security gateway. It sits in front of any backend API,
checks every request, blocks common JWT and protocol attacks, and shows the blocked
attacks on a live dashboard. A built-in attack simulator runs the same 14 attacks
against a deliberately vulnerable service and against SentinelGate, so you can see the
difference side by side.

![SentinelGate dashboard during an attack simulation](docs/screenshots/dashboard.png)

## The problem

Small teams ship APIs with hand-rolled JWT checks, long-lived bearer tokens and no rate
limiting. The usual result is a familiar list of bugs:

- tokens accepted with `alg: none`
- a public key reused as an HMAC secret
- a stolen token that keeps working
- a login form that can be brute-forced all night

Fixing all of this inside every service is a lot of security work for a small team.
SentinelGate puts the fixes in one place, in front of the API.

## What it defends against

| Attack | Defence | Where |
| --- | --- | --- |
| JWT `alg: none`, algorithm confusion, tampered payload, key-injection headers | Server-side ES256 allowlist, our own key by `kid`, strict `iss/aud/exp/nbf/iat/jti/sub` checks | [`tokens/access.py`](gateway/sentinelgate/tokens/access.py) |
| Stolen access token replay | DPoP (RFC 9449): token bound to the client's non-extractable key, per-request signed proofs, jti replay cache | [`dpop/proof.py`](gateway/sentinelgate/dpop/proof.py) |
| Stolen refresh token | One-time rotation; reuse revokes the whole session; DPoP-bound | [`tokens/refresh.py`](gateway/sentinelgate/tokens/refresh.py) |
| Brute force, credential stuffing, request floods | Atomic Redis token buckets (per IP, auth endpoints, per user), exponential login backoff, Argon2id with a concurrency cap | [`traffic/`](gateway/sentinelgate/traffic), [`auth/backoff.py`](gateway/sentinelgate/auth/backoff.py) |
| Slowloris, request smuggling | Nginx header/body timeouts, size limits, rejection of `Content-Length` + `Transfer-Encoding` (checked again in the gateway) | [`nginx/`](nginx), [`traffic/edge.py`](gateway/sentinelgate/traffic/edge.py) |
| Downgrade, man-in-the-middle | TLS 1.2/1.3 only, AEAD ciphers, HSTS, name-constrained local CA | [`nginx/`](nginx), [`scripts/setup.py`](scripts/setup.py) |
| IP spoofing via `X-Forwarded-For` | Trusted only from Nginx with a shared edge secret; Nginx overwrites the header | [`traffic/client_ip.py`](gateway/sentinelgate/traffic/client_ip.py) |
| Forged identity headers, SSRF, unlisted endpoints | Route allowlist, header stripping, fixed upstream, backend accepts only gateway-signed request-bound assertions | [`proxy/`](gateway/sentinelgate/proxy) |

### Extra security features

- **Admin two-factor login (TOTP)** with replay protection and one-time recovery codes. Admin APIs require a session that used MFA.
- **NIST SP 800-63B password policy:** 12+ characters, checked against 46,825 breached passwords.
- **Honeypot routes** (`/.env`, `/.git/config`, `/wp-login.php`…) that trigger escalating automatic IP bans.
- **Tamper-evident audit log:** every security event is hash-chained in PostgreSQL. `verify-audit` and the dashboard pinpoint any edited or deleted record.
- **Session management:** users can see and end their own sessions; admins can log a user out everywhere or revoke a single token.
- **Supply-chain checks:** SHA-256-pinned binaries, `pip-audit`, `npm audit`, gitleaks and CycloneDX SBOMs in CI.
- **Fails closed:** if Redis, PostgreSQL or the signing keys are unavailable, requests get `503` and nothing is let through.

## Architecture

```mermaid
flowchart LR
    client["Clients / dashboard"] -->|HTTPS :8443| nginx["Nginx<br/>TLS, timeouts, limits,<br/>strict framing"]
    nginx -->|"XFF + edge secret"| gateway["Gateway (FastAPI)<br/>bans, honeypots, rate limits,<br/>JWT + DPoP, allowlist"]
    gateway -->|"signed identity assertion"| backend["demo-backend"]
    gateway <--> redis[("Redis<br/>buckets, replay cache,<br/>revocation, live feed")]
    gateway <--> pg[("PostgreSQL<br/>users, sessions,<br/>keys, audit chain")]
```

Details: [docs/architecture.md](docs/architecture.md), including the life of a request.

**Stack:**

- **Gateway:** Python 3.12+, FastAPI, SQLAlchemy 2 (async), Alembic, PyJWT, argon2-cffi, redis-py, httpx
- **Data stores:** PostgreSQL 17 and Redis 8
- **Edge proxy:** Nginx 1.30
- **Dashboard:** React 19, TypeScript, Vite, Recharts
- **Tooling:** pytest, Ruff, GitHub Actions

Everything runs as native processes; no containers are needed.

## Quick start (Windows)

Requires Python 3.12+ and Node 20+. Portable PostgreSQL, Redis and Nginx (about 450 MB)
are downloaded into `.local/` and checked against pinned SHA-256 hashes. No installers
and no admin rights.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt

python scripts/setup.py            # local CA + TLS cert and random secrets (gitignored)
python scripts/local.py install    # download + verify portable binaries
python scripts/local.py init       # create the database cluster
cd dashboard; npm ci; npm run build; cd ..

python scripts/local.py up         # Nginx, gateway, demo-backend (+ PostgreSQL/Redis)
```

In a second terminal, create the first admin. The command prints a QR code for your
authenticator app and 10 recovery codes:

```powershell
python scripts/local.py cli create-admin --username admin
```

Open https://localhost:8443 and sign in. To remove the browser's certificate warning,
trust the local CA for your user only:
`certutil -user -addstore Root secrets\tls\ca.crt`.

On Linux or macOS, install PostgreSQL, Redis and Nginx with your package manager, run
`python scripts/setup.py --pg-port 5432 --redis-port 6379`, and follow the steps in the
CI `e2e` job ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

## Demo: before and after

1. Start everything, including the deliberately vulnerable comparison service (off by default, `127.0.0.1` only):

   ```powershell
   python scripts/local.py up --insecure-demo
   ```

2. Sign in to the dashboard as the admin.

3. Run the attacks against both targets:

   ```powershell
   python scripts/local.py simulate --target both
   ```

4. Watch the live feed and charts fill up as each attack is blocked. The simulator prints a table: attack, defence, expected, actual, PASS/FAIL and the evidence.

Attacks are sent from `127.0.0.2`, so the honeypot ban never locks out your own
dashboard session. The simulator lifts its demo ban at the end so you can run it again.
It only ever talks to these two local services: there is no option to give it a URL or
IP. Each scenario is capped at 100 requests and 5 connections.

## Test results

Measured on 2026-12-17, Windows 11, Python 3.14, against local PostgreSQL 17 and Redis 8:

| Check | Result |
| --- | --- |
| `python scripts/local.py test --cov` | **265 passed**, gateway line+branch coverage **95%** |
| `python scripts/local.py simulate --target both` | **28/28 PASS**: 14 attacks blocked by SentinelGate; 13 succeed against the vulnerable demo (smuggling is refused by its HTTP parser too) |
| Edge (Playwright) drive of the dashboard | TOTP login works, DPoP key reports `extractable: false`, live feed receives events, session survives reload, no CSP violations |
| Live checks through Nginx | TLS 1.1 refused, TRACE → 405, 2 MB body → 413, CL+TE → 400, Slowloris connections dropped after ~10 s |

Full simulator output: [docs/simulator-results.md](docs/simulator-results.md). CI runs
the test suite on Linux with an 80% coverage floor and repeats the simulator run in the
`e2e` job. These are functional results, not performance benchmarks; no load testing
has been done.

## Project layout

| Path | Contents |
| --- | --- |
| [`gateway/`](gateway) | FastAPI gateway: auth, tokens, DPoP, traffic protection, proxy, events, admin API, Alembic migrations |
| [`demo-backend/`](demo-backend) | Sample notes API protected by the gateway |
| [`dashboard/`](dashboard) | React live attack monitor |
| [`attack-simulator/`](attack-simulator) | Attack scenarios (`simulator/`) and the opt-in vulnerable target (`insecure_target/`) |
| [`nginx/`](nginx) | Nginx config templates (rendered locally; the rendered files contain the edge secret) |
| [`scripts/`](scripts) | `setup.py` (secrets, TLS), `local.py` (native runner), blocklist builder |
| [`tests/`](tests) | Unit and integration tests |
| [`docs/`](docs) | [Architecture](docs/architecture.md), [STRIDE threat model](docs/threat-model.md), [interview notes](docs/interview-notes.md), [screenshots](docs/screenshots) |

## Useful commands

```powershell
python scripts/local.py status                       # what is running
python scripts/local.py stop                         # stop everything
python scripts/local.py cli rotate-keys              # rotate the JWT signing key (with overlap)
python scripts/local.py cli verify-audit             # check the audit chain for tampering
python scripts/local.py cli reset-mfa --username X   # re-enrol MFA and log X out everywhere
python scripts/local.py cli unban --ip 1.2.3.4       # lift an automatic ban
python scripts/local.py simulate --list              # list attack scenarios
```

## Limitations

SentinelGate is a portfolio project. It has not been independently audited and it is
not "unhackable". Known limits:

- **No payload inspection.** It is not a WAF; SQL injection or XSS in request bodies must still be handled by the backend.
- **Host compromise wins.** Anyone with shell access and `.env` can mint tokens and rewrite both the audit chain and its Redis anchor. In production, ship anchors to an append-only store and keep keys in a KMS.
- **No container isolation in native mode.** Other local processes can reach the backend port; the signed, request-bound assertion is what makes such requests fail.
- **Per-IP limits** slow down, but do not stop, distributed attacks (botnets, IPv6 rotation).
- **No DPoP server nonces** (optional in RFC 9449). Freshness relies on a 60 s `iat` window plus the jti replay cache.
- **Strict refresh-reuse detection** can log out a client that races its own refresh; the dashboard serialises refreshes to avoid this.
- **Single-instance demo.** The design (Redis-backed state, database-backed keys) supports several gateway instances, but that has not been load-tested.
- **Local TLS uses a private CA.** HSTS is set to one day locally so a dev certificate cannot pin other localhost projects; production should use a public certificate and a long HSTS lifetime.
- **The demo backend keeps notes in memory.** It exists to be protected, not to store data.

## License

[MIT](LICENSE)
