# Attack simulator results

Output of `python scripts/local.py simulate --target both`, captured on 2026-12-17 on a
Windows 11 laptop running the native stack (`python scripts/local.py up --insecure-demo`).
The same run happens in CI on Linux in the `e2e` job (see the uploaded `e2e-results`
artifact).

- **Expected** is what a correct result looks like for that target.
- **insecure** is the deliberately vulnerable demo service, so `succeeded` there means the
  attack worked, which is the point of the comparison.
- The request-smuggling probe is also blocked by the insecure target, because its HTTP
  server library refuses ambiguous framing on its own. That is reported as it is.

```text
+--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------+
| Target   | Attack                                                 | Defence                             | Expected  | Actual    | Result | Evidence                                              |
|----------+--------------------------------------------------------+-------------------------------------+-----------+-----------+--------+-------------------------------------------------------|
| insecure | JWT with alg=none (unsigned, role=admin)               | server-side alg allowlist           | succeeded | succeeded | PASS   | HTTP 200: request accepted                            |
| insecure | Algorithm confusion (HS256 keyed with public key)      | ES256 pinned, HS* refused           | succeeded | succeeded | PASS   | HTTP 200: request accepted                            |
| insecure | Tampered payload (role -> admin)                       | ES256 signature check               | succeeded | succeeded | PASS   | HTTP 200: request accepted                            |
| insecure | Expired token                                          | exp/nbf/iat validation              | succeeded | succeeded | PASS   | HTTP 200: request accepted                            |
| insecure | Stolen access token from another device                | DPoP key binding (cnf.jkt)          | succeeded | succeeded | PASS   | HTTP 200: request accepted                            |
| insecure | Replayed request (same token + proof)                  | DPoP jti replay cache               | succeeded | succeeded | PASS   | HTTP 200: request accepted                            |
| insecure | Normal user calls an admin endpoint                    | route allowlist + role check        | succeeded | succeeded | PASS   | HTTP 200: request accepted                            |
| insecure | Forged identity / X-Forwarded-For headers              | header stripping + signed assertion | succeeded | succeeded | PASS   | HTTP 200: request accepted                            |
| insecure | Refresh token reuse                                    | rotation + family revocation        | succeeded | succeeded | PASS   | HTTP 200: request accepted                            |
| insecure | Password brute force (8 guesses)                       | login backoff + auth rate limit     | succeeded | succeeded | PASS   | 8 wrong guesses, never slowed down                    |
| insecure | Request flood (100 requests, 5 connections)            | Nginx + Redis token buckets         | succeeded | succeeded | PASS   | all 100 requests served                               |
| insecure | Request smuggling (Content-Length + Transfer-Encoding) | strict framing in Nginx             | blocked   | blocked   | PASS   | HTTP/1.1 400 Bad Request                              |
| insecure | Slowloris (5 slow connections)                         | Nginx header timeouts               | succeeded | succeeded | PASS   | 5/5 slow connections still open after 25s             |
| insecure | Scanner probes /.env                                   | honeypot + automatic IP ban         | succeeded | succeeded | PASS   | /.env -> 404; scanner keeps going (HTTP 200)          |
| secure   | JWT with alg=none (unsigned, role=admin)               | server-side alg allowlist           | blocked   | blocked   | PASS   | HTTP 401 alg_not_allowed                              |
| secure   | Algorithm confusion (HS256 keyed with public key)      | ES256 pinned, HS* refused           | blocked   | blocked   | PASS   | HTTP 401 alg_not_allowed                              |
| secure   | Tampered payload (role -> admin)                       | ES256 signature check               | blocked   | blocked   | PASS   | HTTP 401 bad_signature                                |
| secure   | Expired token                                          | exp/nbf/iat validation              | blocked   | blocked   | PASS   | HTTP 401 expired                                      |
| secure   | Stolen access token from another device                | DPoP key binding (cnf.jkt)          | blocked   | blocked   | PASS   | HTTP 401 dpop_key_mismatch                            |
| secure   | Replayed request (same token + proof)                  | DPoP jti replay cache               | blocked   | blocked   | PASS   | HTTP 401 proof_replayed                               |
| secure   | Normal user calls an admin endpoint                    | route allowlist + role check        | blocked   | blocked   | PASS   | HTTP 403 admin_required                               |
| secure   | Forged identity / X-Forwarded-For headers              | header stripping + signed assertion | blocked   | blocked   | PASS   | HTTP 401 missing_token                                |
| secure   | Refresh token reuse                                    | rotation + family revocation        | blocked   | blocked   | PASS   | HTTP 401 invalid_refresh_token; whole session revoked |
| secure   | Password brute force (8 guesses)                       | login backoff + auth rate limit     | blocked   | blocked   | PASS   | throttled at guess 6 (login_throttled)                |
| secure   | Request flood (100 requests, 5 connections)            | Nginx + Redis token buckets         | blocked   | blocked   | PASS   | 34/100 refused with 429, first at request 66          |
| secure   | Request smuggling (Content-Length + Transfer-Encoding) | strict framing in Nginx             | blocked   | blocked   | PASS   | HTTP/1.1 400 Bad Request                              |
| secure   | Slowloris (5 slow connections)                         | Nginx header timeouts               | blocked   | blocked   | PASS   | all 5 slow connections dropped after ~10s             |
| secure   | Scanner probes /.env                                   | honeypot + automatic IP ban         | blocked   | blocked   | PASS   | /.env -> 404; attacker IP then banned (ip_banned)     |
+--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------+
PASS 28  FAIL 0  SKIP 0
```
