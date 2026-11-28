"""python -m simulator [--target secure|insecure|both] [--only KEY,...] [--list]

There is deliberately no option to pass a URL, host or IP address.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass

import httpx
from rich.console import Console
from rich.table import Table

from simulator.net import BudgetExceeded, gateway_cli
from simulator.scenarios import SCENARIOS, Outcome, Scenario
from simulator.session import Session, SetupFailed
from simulator.targets import ATTACKER_IP, TARGETS, Target

console = Console()


@dataclass(frozen=True)
class Row:
    target: Target
    scenario: Scenario
    outcome: Outcome

    @property
    def expected(self) -> str:
        return self.scenario.expected[self.target.key]

    @property
    def verdict(self) -> str:
        if self.outcome.result == "skipped":
            return "SKIP"
        return "PASS" if self.outcome.result == self.expected else "FAIL"


def _lift_demo_ban(target: Target) -> bool:
    """The honeypot scenario bans 127.0.0.2; lift it so the demo can be re-run."""
    if not target.secure:
        return False
    return gateway_cli("unban", "--ip", ATTACKER_IP).returncode == 0


def _reachable(target: Target, session: Session) -> str | None:
    try:
        resp = session.http.client.get("/api/public/status")
    except httpx.HTTPError as exc:
        return f"{target.base_url} is not reachable ({type(exc).__name__})"
    if resp.status_code == 403 and _lift_demo_ban(target):
        console.print(f"[dim]{ATTACKER_IP} was still banned from a previous run; ban lifted[/dim]")
        return None
    return None if resp.status_code < 500 else f"{target.base_url} answered HTTP {resp.status_code}"


def run_target(target: Target, scenarios: list[Scenario]) -> list[Row]:
    console.rule(f"[bold]{target.description}[/bold]  {target.base_url}")
    session = Session(target)
    rows: list[Row] = []
    try:
        problem = _reachable(target, session)
        if problem:
            hint = "--insecure-demo " if not target.secure else ""
            console.print(f"[red]{problem}[/red]\nStart it with: python scripts/local.py up {hint}")
            return rows
        session.sign_up_and_log_in()
        for scenario in scenarios:
            session.http.budget.used = 0  # fresh budget per scenario
            with console.status(f"{scenario.title}…"):
                try:
                    outcome = scenario.run(session)
                except BudgetExceeded as exc:
                    outcome = Outcome("skipped", str(exc))
                except (httpx.HTTPError, OSError, ValueError, KeyError) as exc:
                    outcome = Outcome("skipped", f"error: {type(exc).__name__}")
            rows.append(Row(target, scenario, outcome))
    except SetupFailed as exc:
        console.print(f"[red]{exc}[/red]")
    finally:
        session.close()
    if any(r.scenario.key == "honeypot" for r in rows) and _lift_demo_ban(target):
        console.print(
            f"[dim]Lifted the honeypot ban on {ATTACKER_IP} so the demo can run again.[/dim]"
        )
    return rows


def render(rows: list[Row]) -> None:
    table = Table(title="SentinelGate attack simulation", show_lines=False)
    for column in ("Target", "Attack", "Defence", "Expected", "Actual", "Result", "Evidence"):
        table.add_column(column, overflow="fold")
    colours = {"PASS": "green", "FAIL": "bold red", "SKIP": "yellow"}
    for row in rows:
        table.add_row(
            row.target.key,
            row.scenario.title,
            row.scenario.defence,
            row.expected,
            row.outcome.result,
            f"[{colours[row.verdict]}]{row.verdict}[/]",
            row.outcome.evidence,
        )
    console.print(table)
    counts = {v: sum(r.verdict == v for r in rows) for v in ("PASS", "FAIL", "SKIP")}
    console.print(f"PASS {counts['PASS']}  FAIL {counts['FAIL']}  SKIP {counts['SKIP']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m simulator", description=__doc__)
    parser.add_argument("--target", choices=["secure", "insecure", "both"], default="secure")
    parser.add_argument("--only", help="comma-separated scenario keys (see --list)")
    parser.add_argument("--list", action="store_true", help="list scenarios and exit")
    args = parser.parse_args(argv)

    if args.list:
        for s in SCENARIOS:
            console.print(f"{s.key:<22} {s.title}")
        return 0
    chosen = list(SCENARIOS)
    if args.only:
        wanted = {k.strip() for k in args.only.split(",")}
        unknown = wanted - {s.key for s in SCENARIOS}
        if unknown:
            parser.error(f"unknown scenario(s): {', '.join(sorted(unknown))}")
        chosen = [s for s in SCENARIOS if s.key in wanted]

    keys = ["insecure", "secure"] if args.target == "both" else [args.target]
    rows: list[Row] = []
    for key in keys:
        rows += run_target(TARGETS[key], chosen)
    if not rows:
        return 2
    render(rows)
    return 1 if any(r.verdict == "FAIL" for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
