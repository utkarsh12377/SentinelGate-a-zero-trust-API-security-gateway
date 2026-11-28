"""SentinelGate attack simulator (localhost only).

Runs a fixed set of attack scenarios against this project's own local services and
prints, for each: the attack, the expected result, the actual result and PASS/FAIL.

Safety by construction:
- targets are hard-coded (SentinelGate on https://localhost:8443 and the opt-in
  vulnerable demo on http://127.0.0.1:8081); there is no option to pass a URL or IP
- every scenario has a request budget and a connection cap
- traffic is sent from 127.0.0.2, so the dashboard at 127.0.0.1 is never banned
"""
