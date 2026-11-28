"""The only two places the simulator will ever send traffic to."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CA_FILE = ROOT / "secrets" / "tls" / "ca.crt"

# Attacks come from a second loopback address. The gateway bans attackers by IP, and
# this keeps the admin's own dashboard session (from 127.0.0.1) usable during a demo.
ATTACKER_IP = "127.0.0.2"

# Hard safety limits, applied to every scenario.
MAX_REQUESTS_PER_SCENARIO = 100
MAX_CONNECTIONS = 5
SLOWLORIS_MAX_SECONDS = 25


@dataclass(frozen=True)
class Target:
    key: str
    description: str
    scheme: str
    host: str  # always a loopback address
    port: int
    server_name: str

    @property
    def base_url(self) -> str:
        return f"{self.scheme}://{self.server_name}:{self.port}"

    @property
    def secure(self) -> bool:
        return self.key == "secure"

    @property
    def tls(self) -> bool:
        return self.scheme == "https"


TARGETS: dict[str, Target] = {
    "secure": Target(
        "secure", "SentinelGate (Nginx + gateway)", "https", "127.0.0.1", 8443, "localhost"
    ),
    "insecure": Target(
        "insecure", "Deliberately vulnerable demo", "http", "127.0.0.1", 8081, "127.0.0.1"
    ),
}
