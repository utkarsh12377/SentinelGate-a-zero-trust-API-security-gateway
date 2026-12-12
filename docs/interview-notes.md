# Interview notes

Short, plain-language explanations of every defence in SentinelGate: what attack it
stops, how it works, where the code is, how it is tested, and its trade-offs.

---

## 1. Password storage: Argon2id

**Attack:** someone steals the database and tries to crack the passwords offline.

**Defence:** passwords are hashed with Argon2id using the RFC 9106 "low memory" settings
(3 passes, 64 MiB, 4 lanes). Each guess costs the attacker 64 MiB of memory, which
makes GPU cracking expensive. Every hash has its own random salt. If the settings are
raised later, old hashes are upgraded the next time the user logs in.

**Detail worth mentioning:** Argon2 is deliberately slow, so a login flood could exhaust
memory. Hashing runs in worker threads behind a limiter (4 at a time).

- Code: [`auth/passwords.py`](../gateway/sentinelgate/auth/passwords.py)
- Tests: [`test_passwords.py`](../tests/gateway/test_passwords.py), `test_login_upgrades_weak_hash`

## 2. Password policy (NIST SP 800-63B)

**Attack:** users pick `password1234` or `qwertyuiop123`.

**Defence:**

- Passwords need at least 12 characters (spaces and emoji allowed).
- There are no "must contain a symbol" rules, which NIST advises against.
- Passwords are checked against 46,825 breached passwords from SecLists. The check is case-insensitive, and full-width Unicode tricks are folded first.
- The username, the service name, and repetitive or sequential strings are also refused.

- Code: [`auth/policy.py`](../gateway/sentinelgate/auth/policy.py)
- Tests: [`test_password_policy.py`](../tests/gateway/test_password_policy.py)

## 3. No account enumeration

**Attack:** learn which usernames exist from error messages or response times.

**Defence:** unknown users, malformed usernames, disabled accounts and wrong passwords
all get the same 401 body. For unknown users, the gateway still verifies the password
against a dummy hash, so the timing matches too.

- Code: [`auth/service.py`](../gateway/sentinelgate/auth/service.py) (`authenticate`, `PasswordService.burn`)

## 4. Mass assignment

**Attack:** `POST /auth/register {"username": "me", "password": "...", "role": "admin"}`.

**Defence:** request models use `extra="forbid"`, so unknown fields are rejected. Public
registration always creates a normal user; admins are created only with the CLI.

- Code: [`auth/schemas.py`](../gateway/sentinelgate/auth/schemas.py), [`cli.py`](../gateway/sentinelgate/cli.py)
- Test: `test_register_cannot_request_admin_role`

## 5. JWT hardening

**Attacks:**

- `alg: none` (unsigned token)
- **algorithm confusion**: signing HS256 with the server's *public* key as the HMAC secret
- editing the payload
- pointing the server at the attacker's key (`jku`, `x5u`, embedded `jwk`)

**Defence (the server never lets the token decide how it is checked):**

- The algorithm is fixed to ES256 on the server. `none` and `HS*` are rejected before any parsing.
- The verification key comes from our own key ring by `kid`; key-carrying headers cause rejection.
- `typ` must be `at+jwt` (RFC 9068), so other JWT types cannot be swapped in.
- `iss`, `aud`, `exp`, `nbf`, `iat`, `jti` and `sub` are all required and checked, with 30 s clock skew.
- A token whose lifetime is longer than configured is refused even when the signature is valid.
- Revocation is checked in Redis per token (`jti`) and per session (`sid`).

**Why ES256:** asymmetric signing means the verifier never needs a secret that could
also mint tokens, and P-256 keys are small.

- Code: [`tokens/access.py`](../gateway/sentinelgate/tokens/access.py)
- Tests: [`test_access_tokens.py`](../tests/gateway/test_access_tokens.py), with every attack above as a test

## 6. Signing keys and rotation

- Private keys are encrypted at rest (Fernet) in PostgreSQL. The `kid` is the RFC 7638 thumbprint.
- `rotate-keys` creates a new key. The old key stays in the JWKS for one token lifetime (overlap), so existing tokens keep working, and its private half is deleted immediately.
- If no usable key exists (missing, or can't be decrypted), the gateway returns 503 instead of issuing tokens. That is failing closed.

- Code: [`tokens/keys.py`](../gateway/sentinelgate/tokens/keys.py)
- Tests: [`test_keys.py`](../tests/gateway/test_keys.py)

## 7. Refresh-token rotation and reuse detection

**Attack:** steal a long-lived refresh token and use it to mint access tokens forever.

**Defence:**

- Refresh tokens are 256 random bits, stored only as SHA-256 hashes.
- Every use returns a new one and burns the old one.
- If an *old* token is used again, someone has a copy, so the whole family (session) is revoked. That logs out both the thief and the victim, and the victim notices.

**Concurrency:** `UPDATE ... SET used_at=now() WHERE hash=? AND used_at IS NULL RETURNING`
row-locks the token, so two simultaneous refreshes cannot both win.

**Browser storage:** `HttpOnly; Secure; SameSite=Strict; Path=/auth` cookie, so
JavaScript cannot read it.

- Code: [`tokens/refresh.py`](../gateway/sentinelgate/tokens/refresh.py)
- Tests: [`test_refresh_and_sessions.py`](../tests/gateway/test_refresh_and_sessions.py), including `test_concurrent_rotation_allows_exactly_one_winner`

## 8. DPoP: proof-of-possession tokens (RFC 9449)

**Attack:** a stolen access token (from a log, a proxy or malware) is replayed by someone else.

**Defence:**

- The client holds a private key, which the dashboard creates with WebCrypto `extractable: false`.
- Tokens are bound to the key's thumbprint (`cnf.jkt`).
- Every request carries a fresh signed proof containing:
  - the HTTP method (`htm`)
  - the URL (`htu`), compared to the *configured* public URL and never to `Host` headers
  - the time (`iat`, 60 s window)
  - a unique id (`jti`, stored in Redis with `SET NX EX`, so a replay is refused)
  - the token's hash (`ath`)
- A token without the matching key's proof is useless.

**Order matters:** the replay cache is written only after the signature verifies, so
junk proofs cannot fill it.

- Code: [`dpop/proof.py`](../gateway/sentinelgate/dpop/proof.py), [`auth/guard.py`](../gateway/sentinelgate/auth/guard.py), [`dashboard/src/api/dpop.ts`](../dashboard/src/api/dpop.ts)
- Tests: [`test_dpop.py`](../tests/gateway/test_dpop.py)

## 9. Admin MFA (TOTP)

- Admins enrol at creation (`create-admin` prints a QR code and 10 recovery codes).
- Login is two steps. The MFA challenge is short-lived, allows 5 attempts and is bound to the same DPoP key, so a stolen challenge is useless.
- Each 30-second code works once: `totp_last_step` is advanced atomically, which stops shoulder-surf replays.
- Recovery codes are 80-bit, hashed and single-use.
- Admin APIs require `otp` in the token's `amr` claim, so an admin session without MFA is refused.

- Code: [`auth/mfa.py`](../gateway/sentinelgate/auth/mfa.py)
- Tests: [`test_mfa.py`](../tests/gateway/test_mfa.py)

## 10. Rate limiting: Redis token buckets

**Attack:** request floods and scripted abuse.

**Defence:** a token bucket per IP, a stricter one per IP on login/register/refresh
(10 burst, 12/min), and one per user. Each check is a single Lua script inside Redis,
so concurrent requests cannot overspend. It uses the Redis server clock, so several
gateway instances agree. Nginx adds a coarse per-IP limit in front.

- Code: [`traffic/token_bucket.lua`](../gateway/sentinelgate/traffic/token_bucket.lua), [`traffic/ratelimit.py`](../gateway/sentinelgate/traffic/ratelimit.py)
- Test: `test_concurrent_hits_never_overspend` fires 30 parallel hits at a 10-token bucket; exactly 10 pass

## 11. Login backoff (brute force)

After 5 failures for the same IP and username, the user must wait 1 s, then 2 s, 4 s and
so on, capped at 15 minutes. After 20 failures for a username from *any* IP, the same
applies (against distributed guessing). It is never a permanent lockout, so an attacker
cannot lock someone out for good. Unknown usernames back off identically, which avoids
enumeration.

- Code: [`auth/backoff.py`](../gateway/sentinelgate/auth/backoff.py)
- Tests: [`test_traffic.py`](../tests/gateway/test_traffic.py)

## 12. Trusting X-Forwarded-For safely

Behind Nginx every request comes from 127.0.0.1, so the real IP must come from
`X-Forwarded-For`, which anyone can forge. The gateway believes it only when the TCP
peer is a trusted proxy *and* the request carries a secret header that only Nginx
adds. Nginx *overwrites* the header rather than appending to it.

- Code: [`traffic/client_ip.py`](../gateway/sentinelgate/traffic/client_ip.py), [`nginx/proxy.conf.template`](../nginx/proxy.conf.template)

## 13. Honeypots and automatic bans

Scanners probe `/.env`, `/.git/config`, `/wp-login.php` and similar paths. This API
never serves those, so a hit is a strong signal. The gateway returns a bland 404, logs a
critical event and bans the IP for 2 minutes, doubling on each repeat up to 24 hours.
Admins can list and lift bans.

- Code: [`traffic/bans.py`](../gateway/sentinelgate/traffic/bans.py), [`traffic/edge.py`](../gateway/sentinelgate/traffic/edge.py)

## 14. Nginx: TLS and protocol attacks

- **TLS:** 1.2 and 1.3 only with forward-secret AEAD ciphers; HTTP redirects to HTTPS; HSTS (short locally so a dev cert doesn't pin other localhost projects).
- **Slowloris:** 10 s header and body timeouts. Measured live: 5 slow connections dropped after about 10 s.
- **Request smuggling:** requests with both `Content-Length` and `Transfer-Encoding` get 400 (Nginx and gateway). Nginx buffers bodies and re-frames requests upstream.
- **Other limits:**
  - 1 MiB bodies
  - small header buffers
  - per-IP connection and request limits
  - a method allowlist (TRACE gets 405)
  - health probes hidden
- **Logs:** access logs contain paths only, never query strings or credentials.

- Code: [`nginx/`](../nginx)

## 15. Reverse proxy: allowlist, header hygiene, SSRF

- **Allowlist (positive security):** only method and path pairs listed in [`routes.toml`](../gateway/sentinelgate/proxy/routes.toml) are forwarded, each marked public, user or admin. Encoded dots and slashes, `..`, `//`, backslashes and NUL bytes are refused first.
- **Header hygiene:**
  - hop-by-hop headers and credentials (Authorization, DPoP, Cookie) are dropped;
  - client forwarding and `x-sentinelgate-*` headers are dropped;
  - backend fingerprint headers are stripped from responses.
- **SSRF-safe:** scheme, host and port come only from configuration; redirects are not followed; environment proxy variables are ignored.
- **Signed identity:** the backend gets a 30 s, single-use JWT bound to that request's method and path. The backend refuses anything without it, so calling it directly does not work.

- Code: [`proxy/`](../gateway/sentinelgate/proxy), [`demo_backend/identity.py`](../demo-backend/demo_backend/identity.py)
- Tests: [`test_proxy.py`](../tests/gateway/test_proxy.py), [`test_backend.py`](../tests/demo_backend/test_backend.py)

## 16. Logging without leaking, and a tamper-evident audit log

- **Events:** every block produces a structured event (time, type, severity, IP, method, path, action). Detail fields that look like secrets are always redacted. A test logs in with MFA, refreshes, sends attacks, then searches every log line and stored event for the password, tokens, proof, MFA token, recovery code and TOTP secret: none appear.
- **Hash chain:** each stored event includes `SHA-256(previous hash ‖ event)`. Editing, deleting or reordering any row breaks the chain from that point. The newest hash is also kept in Redis, which catches deleted *last* rows. `verify-audit` and the dashboard show the first broken event.
- **Hot path:** events are written by a background task in batches, under a PostgreSQL advisory lock so the chain stays linear. Requests never wait for the database.

- Code: [`events/`](../gateway/sentinelgate/events)
- Tests: [`test_events.py`](../tests/gateway/test_events.py)

## 17. Fail closed

If Redis, PostgreSQL or the signing keys are unavailable, requests get a generic 503.
There is never a fallback to "allow", and no internal details leak.

- Code: [`errors.py`](../gateway/sentinelgate/errors.py), [`traffic/edge.py`](../gateway/sentinelgate/traffic/edge.py)
- Tests: [`test_health_and_failclosed.py`](../tests/gateway/test_health_and_failclosed.py), `test_redis_outage_fails_closed_at_the_edge`

## 18. Dashboard security

- **Content Security Policy:** no inline scripts, same-origin only, no framing. Verified in Edge with no CSP violations.
- **Key and token storage:**
  - DPoP key generated as non-extractable (the Edge test confirmed `extractable: false`);
  - access token in memory only;
  - refresh token in an `HttpOnly` cookie;
  - refreshes are single-flight, because reuse would revoke the session.
- **Live feed:** uses `fetch` instead of `EventSource`, which cannot send DPoP headers.

- Code: [`dashboard/src/api/`](../dashboard/src/api), [`nginx/dashboard_headers.conf.template`](../nginx/dashboard_headers.conf.template)

## 19. Attack simulator safety

- Targets are hard-coded to the two local services, and the CLI has no URL or IP options.
- Each scenario is capped at 100 requests and 5 connections.
- Traffic is sent from `127.0.0.2`, so banning the attacker never locks out the admin's own dashboard at `127.0.0.1`.
- The deliberately vulnerable comparison service is separate code that is off by default, so it can never act as a bypass.

- Code: [`attack-simulator/`](../attack-simulator)
- Results: [`simulator-results.md`](simulator-results.md)

## 20. Supply chain

- **Pinning:**
  - Python and npm dependencies are pinned;
  - Windows binaries are pinned by SHA-256 (PostgreSQL from EDB's published checksum, Redis from the release digest, Nginx after checking its PGP signature).
- **CI checks:**
  - `pip-audit` and `npm audit`;
  - gitleaks scans the whole git history;
  - CycloneDX SBOMs are published as build artifacts.

- Code: [`scripts/local.py`](../scripts/local.py), [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)

---

## Likely interview questions

- **Why DPoP instead of just short-lived tokens?** Short lifetimes shrink the window, but a stolen token still works inside it. DPoP makes the token useless without a key that never leaves the client.
- **Why does reuse revoke the whole family?** The server can't tell whether the thief or the victim used the token first, so it ends the session for both. The victim notices and logs in again; the thief is shut out.
- **What happens if Redis goes down?** Everything that needs Redis (rate limits, replay cache, revocation) is a security check, so the gateway returns 503 rather than skipping them.
- **Where is this still weak?** See the residual risks in the [threat model](threat-model.md#residual-risks): host compromise, no payload inspection (not a WAF), no DPoP server nonces, distributed brute force, and no container network isolation in native mode.
