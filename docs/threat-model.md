# Threat model (STRIDE)

## Scope and assumptions

**In scope:** the Nginx edge, the gateway, its PostgreSQL/Redis state, the dashboard and
the path to the protected backend.

**Assets:**

- user credentials
- access and refresh tokens
- DPoP private keys
- JWT signing keys
- TOTP secrets and recovery codes
- the security-event log
- the protected backend's data

**Trust boundaries:**

1. Internet/client ↔ Nginx (TLS)
2. Nginx ↔ gateway (loopback plus edge secret)
3. Gateway ↔ PostgreSQL/Redis (loopback plus passwords)
4. Gateway ↔ backend (loopback plus signed assertion)
5. Operator ↔ admin CLI (shell access to the host)

**Assumptions:**

- The host OS and the operator's shell are trusted.
- Someone with shell access and the `.env` file can do anything.
- Browsers enforce same-origin rules, CSP and `HttpOnly` cookies.
- The cryptography libraries (`cryptography`, PyJWT, argon2-cffi, WebCrypto) are correct.

**Out of scope:**

- Volumetric DDoS beyond one host's capacity
- Compromise of the host OS
- Supply-chain attacks on the pinned dependencies beyond what `pip-audit`, `npm audit` and the SBOM help detect
- Vulnerabilities inside the protected backend's own business logic

## S: Spoofing

| Threat | Mitigation | Where |
| --- | --- | --- |
| Forged JWT (`alg=none`, HS256 keyed with the public key, edited claims) | Algorithm pinned to ES256 server-side; `none`/`HS*` refused before parsing; signature verified with our own key by `kid` | [`tokens/access.py`](../gateway/sentinelgate/tokens/access.py) |
| Key injection via `jku`, `x5u`, `jwk`, `x5c`, `crit` headers | Tokens carrying them are rejected; keys only come from the key ring | [`tokens/access.py`](../gateway/sentinelgate/tokens/access.py) |
| Stolen access token used elsewhere | DPoP: token bound to the client key (`cnf.jkt`); each request needs a fresh proof signed by that key | [`dpop/proof.py`](../gateway/sentinelgate/dpop/proof.py), [`auth/guard.py`](../gateway/sentinelgate/auth/guard.py) |
| Stolen refresh token | Single-use rotation; reuse revokes the family; refresh also requires the bound DPoP key | [`tokens/refresh.py`](../gateway/sentinelgate/tokens/refresh.py) |
| Password guessing / credential stuffing | Argon2id, NIST policy with 46k breached passwords, exponential backoff per IP+user and per user, auth rate limit | [`auth/`](../gateway/sentinelgate/auth) |
| Admin account takeover with a password only | TOTP required for admins; code replay blocked; MFA challenge bound to the client key and attempt-limited | [`auth/mfa.py`](../gateway/sentinelgate/auth/mfa.py) |
| Client pretends to be another IP (`X-Forwarded-For`) | Believed only from a trusted proxy peer that also presents the edge secret; Nginx overwrites the header | [`traffic/client_ip.py`](../gateway/sentinelgate/traffic/client_ip.py) |
| Client forges identity headers to the backend | All `x-sentinelgate-*` and forwarding headers stripped; backend accepts only a signed, request-bound, single-use assertion | [`proxy/`](../gateway/sentinelgate/proxy), [`demo_backend/identity.py`](../demo-backend/demo_backend/identity.py) |
| Fake server (man-in-the-middle) | TLS 1.2/1.3 only, AEAD ciphers, HSTS; local CA is name-constrained to localhost | [`nginx/`](../nginx), [`scripts/setup.py`](../scripts/setup.py) |

## T: Tampering

| Threat | Mitigation | Where |
| --- | --- | --- |
| Modified token claims | ES256 signature over header and payload | [`tokens/access.py`](../gateway/sentinelgate/tokens/access.py) |
| Modified DPoP proof (method, URL, token hash) | Proof signature; `htm`, `htu` (against the configured public URL, not request headers), `ath` checked | [`dpop/proof.py`](../gateway/sentinelgate/dpop/proof.py) |
| Request smuggling (Content-Length + Transfer-Encoding) | Nginx rejects ambiguous framing; gateway rejects it again for direct access; Nginx buffers bodies and re-frames upstream | [`nginx/`](../nginx), [`traffic/edge.py`](../gateway/sentinelgate/traffic/edge.py) |
| Path tricks (`%2e%2e`, `%2f`, `//`, `..`) to reach unlisted routes | Rejected before routing; only allowlisted method+path pairs are forwarded | [`proxy/allowlist.py`](../gateway/sentinelgate/proxy/allowlist.py) |
| Mass assignment (`{"role": "admin"}` at registration) | Request models forbid unknown fields; admins only via CLI | [`auth/schemas.py`](../gateway/sentinelgate/auth/schemas.py) |
| Editing or deleting audit records to hide an attack | Hash chain with a Redis anchor; `verify-audit` and the dashboard pinpoint the first broken row | [`events/chain.py`](../gateway/sentinelgate/events/chain.py) |

## R: Repudiation

| Threat | Mitigation | Where |
| --- | --- | --- |
| "That request wasn't me" / no trail of attacks | Structured events (time, type, severity, IP, method, path, user, request id) for every blocked or suspicious action and every admin action | [`events/`](../gateway/sentinelgate/events) |
| Log tampering | Hash chain (see Tampering) | [`events/chain.py`](../gateway/sentinelgate/events/chain.py) |
| Event flood hiding real attacks | Flood events recorded once per IP per 10 s window, while every request is still counted | [`traffic/edge.py`](../gateway/sentinelgate/traffic/edge.py) |

## I: Information disclosure

| Threat | Mitigation | Where |
| --- | --- | --- |
| Secrets in logs (passwords, tokens, keys, proofs) | Event detail is redacted by key name; no request bodies or headers are logged; Nginx logs paths only; a test sweeps logs and stored events for every secret used | [`events/model.py`](../gateway/sentinelgate/events/model.py), [`tests/gateway/test_events.py`](../tests/gateway/test_events.py) |
| Validation errors echoing passwords back | Custom handler returns location/message/type only | [`errors.py`](../gateway/sentinelgate/errors.py) |
| User enumeration | Same error and same Argon2 cost for unknown, malformed, disabled or wrong-password logins; backoff keyed identically for unknown users | [`auth/service.py`](../gateway/sentinelgate/auth/service.py), [`auth/backoff.py`](../gateway/sentinelgate/auth/backoff.py) |
| Database dump exposes tokens or keys | Refresh tokens and recovery codes stored as SHA-256; passwords Argon2id; signing keys and TOTP secrets Fernet-encrypted; retired private keys destroyed | [`models.py`](../gateway/sentinelgate/models.py), [`tokens/keys.py`](../gateway/sentinelgate/tokens/keys.py) |
| XSS stealing tokens from the dashboard | Strict CSP (no inline script, same-origin only); access token in memory; refresh token `HttpOnly`; DPoP key non-extractable | [`nginx/dashboard_headers.conf.template`](../nginx/dashboard_headers.conf.template), [`dashboard/src/api/`](../dashboard/src/api) |
| Fingerprinting the stack | `server_tokens off`, backend `Server`/`X-Powered-By` stripped, no error details or stack traces | [`proxy/forwarder.py`](../gateway/sentinelgate/proxy/forwarder.py), [`errors.py`](../gateway/sentinelgate/errors.py) |
| Other users' data | Backend scopes notes per user; foreign IDs look like 404 | [`demo_backend/app.py`](../demo-backend/demo_backend/app.py) |

## D: Denial of service

| Threat | Mitigation | Where |
| --- | --- | --- |
| Request floods | Nginx per-IP request/connection limits plus Redis token buckets (per IP, per auth endpoint, per user), all atomic | [`traffic/ratelimit.py`](../gateway/sentinelgate/traffic/ratelimit.py), [`traffic/token_bucket.lua`](../gateway/sentinelgate/traffic/token_bucket.lua) |
| Slowloris / slow bodies | 10 s header and body timeouts; Nginx buffers bodies before the app sees them | [`nginx/nginx.conf.template`](../nginx/nginx.conf.template) |
| Memory exhaustion via Argon2 login flood | Hashing concurrency capped; DPoP and backoff checked before hashing | [`auth/passwords.py`](../gateway/sentinelgate/auth/passwords.py), [`auth/routes.py`](../gateway/sentinelgate/auth/routes.py) |
| Huge bodies/headers | 1 MiB body limit (Nginx and gateway), header buffer limits | [`nginx/`](../nginx), [`proxy/router.py`](../gateway/sentinelgate/proxy/router.py) |
| Locking victims out with failed logins | Backoff is temporary and capped (15 min), stricter per IP+user than per user | [`auth/backoff.py`](../gateway/sentinelgate/auth/backoff.py) |
| Filling the DPoP replay cache with junk | Proof jti cached only after its signature verifies; entries expire | [`dpop/proof.py`](../gateway/sentinelgate/dpop/proof.py) |
| Random `kid` values forcing key reloads | Unknown-kid reloads limited to one per 5 s | [`tokens/keys.py`](../gateway/sentinelgate/tokens/keys.py) |

## E: Elevation of privilege

| Threat | Mitigation | Where |
| --- | --- | --- |
| Normal user calls admin APIs | Route allowlist declares `admin`; gateway checks role and `amr` contains `otp`; backend re-checks role | [`auth/guard.py`](../gateway/sentinelgate/auth/guard.py), [`proxy/routes.toml`](../gateway/sentinelgate/proxy/routes.toml) |
| SSRF via the proxy | Upstream scheme/host/port only from config; redirects not followed; env proxies ignored | [`proxy/forwarder.py`](../gateway/sentinelgate/proxy/forwarder.py) |
| Reaching unlisted backend endpoints | Positive allowlist; invalid allowlist stops startup | [`proxy/allowlist.py`](../gateway/sentinelgate/proxy/allowlist.py) |
| Using the attack tooling against others | Simulator targets hard-coded to loopback; no URL/IP options; request and connection caps | [`attack-simulator/simulator/targets.py`](../attack-simulator/simulator/targets.py) |
| Fail-open when a dependency breaks | Redis/DB/key errors return 503; no "allow" fallback anywhere | [`errors.py`](../gateway/sentinelgate/errors.py), [`traffic/edge.py`](../gateway/sentinelgate/traffic/edge.py) |

## Residual risks

These are known and accepted for this project; the README's
[limitations](../README.md#limitations) section lists them too.

- **Host compromise:** anyone with shell access and `.env` controls everything, including the audit anchor in Redis. Production should ship chain anchors to an append-only external store.
- **Distributed attacks:** botnets, IPv6 rotation and credential stuffing from many IPs are only partly slowed by per-user backoff.
- **No payload inspection:** there is no WAF-style inspection for SQL injection or XSS; the backend must validate its own input.
- **No DPoP server nonces:** the optional DPoP server nonce is not implemented. Freshness relies on a 60 s `iat` window plus the jti cache.
- **No container isolation:** in native mode, other local processes can reach the backend port; signed assertions make those requests fail.
- **Strict refresh-reuse detection:** a client racing its own refresh can lose its session. The dashboard serialises refreshes to avoid this.
