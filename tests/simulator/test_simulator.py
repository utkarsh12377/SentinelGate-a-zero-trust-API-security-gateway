"""The simulator's safety rails, its forging toolbox and the vulnerable demo target."""

from __future__ import annotations

import ipaddress
import time

import httpx
import jwt
import pytest
from jwt.algorithms import ECAlgorithm

from insecure_target.app import PUBLIC_PEM, create_app, insecure_verify
from simulator.__main__ import main
from simulator.jose import DpopKey, hmac_signed, jwk_to_pem, parts, unsigned, with_payload
from simulator.net import Budget, BudgetExceeded
from simulator.scenarios import SCENARIOS
from simulator.targets import ATTACKER_IP, MAX_CONNECTIONS, MAX_REQUESTS_PER_SCENARIO, TARGETS

# ------------------------------------------------------------------ safety rails


def test_targets_are_hard_coded_loopback_addresses() -> None:
    assert set(TARGETS) == {"secure", "insecure"}
    for target in TARGETS.values():
        assert ipaddress.ip_address(target.host).is_loopback
        assert target.server_name in ("localhost", "127.0.0.1")
    assert ipaddress.ip_address(ATTACKER_IP).is_loopback


@pytest.mark.parametrize(
    "argv",
    [["--url", "https://example.com"], ["--host", "10.0.0.1"], ["--target", "https://evil"]],
)
def test_cli_accepts_no_url_or_ip(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 2


def test_caps_are_small() -> None:
    assert MAX_REQUESTS_PER_SCENARIO <= 100
    assert MAX_CONNECTIONS <= 5


def test_budget_is_enforced() -> None:
    budget = Budget(limit=3)
    budget.spend(3)
    with pytest.raises(BudgetExceeded):
        budget.spend()


def test_scenario_registry() -> None:
    keys = [s.key for s in SCENARIOS]
    assert len(keys) == len(set(keys)) == 14
    required = {"alg-none", "alg-confusion", "tampered-payload", "expired-token", "dpop-replay",
                "refresh-reuse", "brute-force", "rate-limit-burst", "slowloris",
                "conflicting-lengths"}  # fmt: skip
    assert required <= set(keys)
    for scenario in SCENARIOS:
        assert scenario.expected["secure"] == "blocked"
        assert scenario.expected["insecure"] in ("blocked", "succeeded")


def test_list_and_unknown_scenarios(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--list"]) == 0
    assert "alg-none" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        main(["--only", "rm-rf"])


# ------------------------------------------------------------------ forging toolbox


def test_unsigned_and_tampered_tokens() -> None:
    forged = unsigned({"alg": "none"}, {"role": "admin"})
    assert forged.endswith(".")
    assert parts(forged)[1] == {"role": "admin"}
    edited = with_payload("eyJhbGciOiJFUzI1NiJ9.eyJyb2xlIjoidXNlciJ9.sig", role="admin")
    assert parts(edited)[1]["role"] == "admin" and edited.endswith(".sig")


def test_hmac_signed_token_verifies_with_the_same_secret() -> None:
    token = hmac_signed({"alg": "HS256", "typ": "JWT"}, {"sub": "x"}, b"k" * 32)
    assert jwt.decode(token, b"k" * 32, algorithms=["HS256"]) == {"sub": "x"}


def test_jwk_to_pem_round_trip() -> None:
    key = DpopKey()
    pem = jwk_to_pem(key.jwk)
    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")


def test_dpop_proof_is_valid() -> None:
    key = DpopKey()
    proof = key.proof("GET", "https://localhost:8443/api/notes?x=1", access_token="abc")
    header = jwt.get_unverified_header(proof)
    assert header["typ"] == "dpop+jwt" and "d" not in header["jwk"]
    public = ECAlgorithm.from_jwk(header["jwk"])
    claims = jwt.decode(proof, public, algorithms=["ES256"])  # type: ignore[arg-type]
    assert claims["htu"] == "https://localhost:8443/api/notes"
    assert claims["htm"] == "GET" and "ath" in claims


# ------------------------------------------------------------------ the vulnerable target


def test_insecure_verifier_really_is_insecure() -> None:
    assert insecure_verify(unsigned({"alg": "none"}, {"role": "admin"}))["role"] == "admin"
    confused = hmac_signed({"alg": "HS256"}, {"role": "admin"}, PUBLIC_PEM)
    assert insecure_verify(confused)["role"] == "admin"
    expired = with_payload(
        jwt.encode({"exp": int(time.time()) - 60}, "x" * 32, algorithm="HS256"), role="admin"
    )
    with pytest.raises(Exception):  # noqa: B017 - HS with a wrong secret is still refused
        insecure_verify(expired)


@pytest.fixture
async def insecure() -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=create_app())
    async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8081") as c:
        yield c


async def test_insecure_target_demonstrates_its_mistakes(insecure: httpx.AsyncClient) -> None:
    creds = {"username": "victim", "password": "victim-password"}
    assert (await insecure.post("/register", json=creds)).status_code == 201
    tokens = (await insecure.post("/login", json=creds)).json()
    stats = await insecure.get(
        "/api/admin/stats", headers={"Authorization": f"Bearer {tokens['access_token']}"}
    )
    assert stats.status_code == 200  # broken access control
    spoofed = await insecure.get("/api/notes", headers={"X-User": "admin", "X-Role": "admin"})
    assert spoofed.json()["role"] == "admin"  # trusts client identity headers
    for _ in range(2):  # refresh tokens never rotate
        resp = await insecure.post("/refresh", json={"refresh_token": tokens["refresh_token"]})
        assert resp.status_code == 200
    for _ in range(10):  # no backoff
        wrong = await insecure.post("/login", json={**creds, "password": "nope"})
        assert wrong.status_code == 401
    assert (await insecure.get("/public-key.pem")).json()["pem"].startswith("-----BEGIN")
