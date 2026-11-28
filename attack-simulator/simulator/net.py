"""HTTP and raw-socket plumbing with the request budget enforced on every call."""

from __future__ import annotations

import os
import socket
import ssl
import subprocess
import sys

import httpx

from simulator.targets import (
    ATTACKER_IP,
    CA_FILE,
    MAX_CONNECTIONS,
    MAX_REQUESTS_PER_SCENARIO,
    ROOT,
    Target,
)


class BudgetExceeded(RuntimeError):
    pass


class Budget:
    def __init__(self, limit: int = MAX_REQUESTS_PER_SCENARIO) -> None:
        self.limit = limit
        self.used = 0

    def spend(self, count: int = 1) -> None:
        self.used += count
        if self.used > self.limit:
            raise BudgetExceeded(f"scenario exceeded its budget of {self.limit} requests")


def tls_context() -> ssl.SSLContext:
    if not CA_FILE.exists():
        raise SystemExit("secrets/tls/ca.crt not found: run `python scripts/setup.py` first")
    return ssl.create_default_context(cafile=str(CA_FILE))


class Http:
    """An httpx client pinned to one target, sending from the attacker address."""

    def __init__(self, target: Target) -> None:
        self.target = target
        self.budget = Budget()
        transport = httpx.HTTPTransport(
            local_address=ATTACKER_IP,
            verify=tls_context() if target.tls else True,
            limits=httpx.Limits(max_connections=MAX_CONNECTIONS),
        )
        self.client = httpx.Client(
            transport=transport,
            base_url=target.base_url,
            timeout=10.0,
            follow_redirects=False,
            trust_env=False,
            event_hooks={"request": [lambda _request: self.budget.spend()]},
        )

    def url(self, path: str) -> str:
        return self.target.base_url + path

    def close(self) -> None:
        self.client.close()


def raw_connection(target: Target, timeout: float = 15.0) -> socket.socket:
    """A plain (or TLS) socket for protocol-level attacks, counted by the caller."""
    sock = socket.create_connection(
        (target.host, target.port), timeout=timeout, source_address=(ATTACKER_IP, 0)
    )
    if target.tls:
        return tls_context().wrap_socket(sock, server_hostname=target.server_name)
    return sock


def gateway_cli(*args: str) -> subprocess.CompletedProcess[str]:
    """Run the local gateway's admin CLI (same machine, same .env)."""
    env = {**os.environ}
    env["PYTHONPATH"] = os.pathsep.join(
        filter(None, [str(ROOT / "gateway"), env.get("PYTHONPATH")])
    )
    return subprocess.run(  # noqa: S603 - fixed module, fixed arguments
        [sys.executable, "-m", "sentinelgate.cli", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
