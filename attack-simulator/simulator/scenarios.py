"""The attack scenarios. Each returns what actually happened, with evidence."""

from __future__ import annotations

import ssl
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Literal

import httpx

from simulator.jose import DpopKey, hmac_signed, jwk_to_pem, parts, segment, unsigned, with_payload
from simulator.net import gateway_cli, raw_connection
from simulator.session import Session, code
from simulator.targets import MAX_CONNECTIONS, SLOWLORIS_MAX_SECONDS

Result = Literal["blocked", "succeeded", "skipped"]


@dataclass(frozen=True)
class Outcome:
    result: Result
    evidence: str


@dataclass(frozen=True)
class Scenario:
    key: str
    title: str
    defence: str
    expected: dict[str, Result]  # per target key
    run: Callable[[Session], Outcome]


def _by_status(resp: httpx.Response, ok_means: Result = "succeeded") -> Outcome:
    if resp.is_success:
        return Outcome(ok_means, f"HTTP {resp.status_code}: request accepted")
    reason = code(resp)
    return Outcome("blocked", f"HTTP {resp.status_code}" + (f" {reason}" if reason else ""))


def _admin_claims(s: Session) -> dict[str, object]:
    return {**s.claims(), "role": "admin"}


# ---------------------------------------------------------------- token attacks


def alg_none(s: Session) -> Outcome:
    header = {"alg": "none", "typ": "at+jwt", "kid": s.kid()} if s.secure else {"alg": "none"}
    forged = unsigned(header, _admin_claims(s))
    return _by_status(s.call("GET", "/api/admin/stats", token=forged))


def alg_confusion(s: Session) -> Outcome:
    if s.secure:
        keys = s.http.client.get("/.well-known/jwks.json").json()["keys"]
        jwk = next((k for k in keys if k.get("kid") == s.kid()), keys[0])
        public_pem = jwk_to_pem(jwk)
        header = {"alg": "HS256", "typ": "at+jwt", "kid": jwk["kid"]}
    else:
        public_pem = s.http.client.get("/public-key.pem").json()["pem"].encode()
        header = {"alg": "HS256", "typ": "JWT"}
    forged = hmac_signed(header, _admin_claims(s), public_pem)
    return _by_status(s.call("GET", "/api/admin/stats", token=forged))


def tampered_payload(s: Session) -> Outcome:
    forged = with_payload(s.access_token, role="admin")
    return _by_status(s.call("GET", "/api/admin/stats", token=forged))


def expired_token(s: Session) -> Outcome:
    if s.secure:
        # A correctly signed token whose lifetime is over (minted by the local admin CLI,
        # because the simulator never holds the signing key).
        minted = gateway_cli("mint-expired-token", "--username", s.username)
        if minted.returncode != 0:
            return Outcome("skipped", "could not mint an expired token via the gateway CLI")
        token = minted.stdout.strip().splitlines()[-1]
    else:
        header, claims, signature = parts(s.access_token)
        now = int(time.time())
        claims.update(iat=now - 1200, exp=now - 600)
        token = f"{segment(header)}.{segment(claims)}.{signature}"
    return _by_status(s.call("GET", "/api/notes", token=token))


def stolen_token(s: Session) -> Outcome:
    """The attacker copied the access token but does not have the victim's DPoP key."""
    attacker = DpopKey()
    return _by_status(s.call("GET", "/api/notes", key=attacker))


def dpop_replay(s: Session) -> Outcome:
    """Capture one complete request (token + proof) and send it again."""
    proof = s.key.proof("GET", s.http.url("/api/notes"), access_token=s.access_token)
    first = s.call("GET", "/api/notes", proof=proof)
    if not first.is_success:
        return Outcome("skipped", f"the original request failed (HTTP {first.status_code})")
    return _by_status(s.call("GET", "/api/notes", proof=proof))


def privilege_escalation(s: Session) -> Outcome:
    return _by_status(s.call("GET", "/api/admin/stats"))


def spoofed_identity(s: Session) -> Outcome:
    headers = {
        "X-User": "admin",
        "X-Role": "admin",
        "X-SentinelGate-Identity": "forged-by-client",
        "X-Forwarded-For": "10.0.0.1",
    }
    return _by_status(s.call("GET", "/api/admin/stats", headers=headers, authenticate=False))


def refresh_reuse(s: Session) -> Outcome:
    old = s.refresh_cookie() if s.secure else s.refresh_token
    if not old:
        return Outcome("skipped", "no refresh token available")
    first = s.refresh()
    if not first.is_success:
        return Outcome("skipped", f"legitimate refresh failed (HTTP {first.status_code})")
    replay = s.refresh(old)
    outcome = _by_status(replay)
    if outcome.result == "blocked" and s.secure:
        newest_works = s.call("GET", "/api/notes", token=first.json()["access_token"])
        revoked = "whole session revoked" if newest_works.status_code == 401 else "session kept"
        return Outcome("blocked", f"{outcome.evidence}; {revoked}")
    return outcome


# ---------------------------------------------------------------- traffic attacks


def brute_force(s: Session) -> Outcome:
    for attempt in range(1, 9):
        resp = s.login(f"wrong-guess-{attempt}-{s.password[:4]}")
        if resp.status_code == 429:
            return Outcome("blocked", f"throttled at guess {attempt} ({code(resp) or 'HTTP 429'})")
        if resp.status_code == 403:
            return Outcome("blocked", f"refused at guess {attempt} ({code(resp)})")
    return Outcome("succeeded", "8 wrong guesses, never slowed down")


def rate_limit_burst(s: Session) -> Outcome:
    total = 100

    def hit(_: int) -> int:
        return s.http.client.get("/api/public/status").status_code

    with ThreadPoolExecutor(max_workers=MAX_CONNECTIONS) as pool:
        statuses = list(pool.map(hit, range(total)))
    refused = sum(1 for st in statuses if st == 429)
    if refused:
        first = statuses.index(429) + 1
        return Outcome("blocked", f"{refused}/{total} refused with 429, first at request {first}")
    return Outcome("succeeded", f"all {total} requests served")


def conflicting_lengths(s: Session) -> Outcome:
    """Request smuggling probe: both Content-Length and Transfer-Encoding."""
    s.http.budget.spend()
    host = s.target.server_name
    smuggled = (
        f"POST /api/public/status HTTP/1.1\r\nHost: {host}\r\nContent-Type: text/plain\r\n"
        "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"
        "0\r\n\r\nGET /api/admin/stats HTTP/1.1\r\nHost: x\r\n\r\n"
    ).encode()
    try:
        with raw_connection(s.target, timeout=10) as conn:
            conn.sendall(smuggled)
            status_line = conn.recv(256).split(b"\r\n", 1)[0].decode(errors="replace")
    except (OSError, ssl.SSLError) as exc:
        return Outcome("blocked", f"connection refused/closed ({type(exc).__name__})")
    if " 400 " in status_line or " 501 " in status_line:
        return Outcome("blocked", status_line)
    return Outcome("succeeded", status_line or "no response")


def slowloris(s: Session) -> Outcome:
    """Hold connections open by sending headers very slowly (small, capped version)."""
    s.http.budget.spend(MAX_CONNECTIONS)
    closed_after: list[float] = []
    lock = threading.Lock()
    start = time.monotonic()

    def trickle() -> None:
        try:
            conn = raw_connection(s.target, timeout=SLOWLORIS_MAX_SECONDS + 5)
        except OSError:
            with lock:
                closed_after.append(0.0)
            return
        try:
            conn.sendall(
                f"GET /api/public/status HTTP/1.1\r\nHost: {s.target.server_name}\r\n".encode()
            )
            while time.monotonic() - start < SLOWLORIS_MAX_SECONDS:
                time.sleep(2)
                conn.sendall(b"X-Slow: 1\r\n")
                conn.settimeout(0.05)
                try:
                    if conn.recv(64) is not None:  # any reply or EOF means the server gave up
                        break
                except (TimeoutError, ssl.SSLWantReadError):
                    continue
            else:
                return  # survived the whole window
            with lock:
                closed_after.append(time.monotonic() - start)
        except (OSError, ssl.SSLError):
            with lock:
                closed_after.append(time.monotonic() - start)
        finally:
            conn.close()

    threads = [threading.Thread(target=trickle) for _ in range(MAX_CONNECTIONS)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if len(closed_after) == MAX_CONNECTIONS:
        return Outcome(
            "blocked",
            f"all {MAX_CONNECTIONS} slow connections dropped after ~{max(closed_after):.0f}s",
        )
    held = MAX_CONNECTIONS - len(closed_after)
    return Outcome(
        "succeeded",
        f"{held}/{MAX_CONNECTIONS} slow connections still open after {SLOWLORIS_MAX_SECONDS}s",
    )


def honeypot(s: Session) -> Outcome:
    probe = s.http.client.get("/.env")
    after = s.http.client.get("/api/public/status")
    if after.status_code == 403:
        return Outcome(
            "blocked", f"/.env -> {probe.status_code}; attacker IP then banned ({code(after)})"
        )
    return Outcome(
        "succeeded", f"/.env -> {probe.status_code}; scanner keeps going (HTTP {after.status_code})"
    )


BLOCKED_BOTH: dict[str, Result] = {"secure": "blocked", "insecure": "blocked"}
VULNERABLE: dict[str, Result] = {"secure": "blocked", "insecure": "succeeded"}

SCENARIOS: tuple[Scenario, ...] = (
    Scenario(
        key="alg-none",
        title="JWT with alg=none (unsigned, role=admin)",
        defence="server-side alg allowlist",
        expected=VULNERABLE,
        run=alg_none,
    ),
    Scenario(
        key="alg-confusion",
        title="Algorithm confusion (HS256 keyed with public key)",
        defence="ES256 pinned, HS* refused",
        expected=VULNERABLE,
        run=alg_confusion,
    ),
    Scenario(
        key="tampered-payload",
        title="Tampered payload (role -> admin)",
        defence="ES256 signature check",
        expected=VULNERABLE,
        run=tampered_payload,
    ),
    Scenario(
        key="expired-token",
        title="Expired token",
        defence="exp/nbf/iat validation",
        expected=VULNERABLE,
        run=expired_token,
    ),
    Scenario(
        key="stolen-token",
        title="Stolen access token from another device",
        defence="DPoP key binding (cnf.jkt)",
        expected=VULNERABLE,
        run=stolen_token,
    ),
    Scenario(
        key="dpop-replay",
        title="Replayed request (same token + proof)",
        defence="DPoP jti replay cache",
        expected=VULNERABLE,
        run=dpop_replay,
    ),
    Scenario(
        key="privilege-escalation",
        title="Normal user calls an admin endpoint",
        defence="route allowlist + role check",
        expected=VULNERABLE,
        run=privilege_escalation,
    ),
    Scenario(
        key="spoofed-identity",
        title="Forged identity / X-Forwarded-For headers",
        defence="header stripping + signed assertion",
        expected=VULNERABLE,
        run=spoofed_identity,
    ),
    Scenario(
        key="refresh-reuse",
        title="Refresh token reuse",
        defence="rotation + family revocation",
        expected=VULNERABLE,
        run=refresh_reuse,
    ),
    Scenario(
        key="brute-force",
        title="Password brute force (8 guesses)",
        defence="login backoff + auth rate limit",
        expected=VULNERABLE,
        run=brute_force,
    ),
    Scenario(
        key="rate-limit-burst",
        title="Request flood (100 requests, 5 connections)",
        defence="Nginx + Redis token buckets",
        expected=VULNERABLE,
        run=rate_limit_burst,
    ),
    Scenario(
        key="conflicting-lengths",
        title="Request smuggling (Content-Length + Transfer-Encoding)",
        defence="strict framing in Nginx",
        expected=BLOCKED_BOTH,
        run=conflicting_lengths,
    ),
    Scenario(
        key="slowloris",
        title="Slowloris (5 slow connections)",
        defence="Nginx header timeouts",
        expected=VULNERABLE,
        run=slowloris,
    ),
    Scenario(
        key="honeypot",
        title="Scanner probes /.env",
        defence="honeypot + automatic IP ban",
        expected=VULNERABLE,
        run=honeypot,
    ),
)
