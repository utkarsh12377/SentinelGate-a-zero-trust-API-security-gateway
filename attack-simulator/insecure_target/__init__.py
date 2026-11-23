"""DELIBERATELY VULNERABLE demo service. Never deploy it.

It exists only so the attack simulator can show a before/after comparison: the
same attacks succeed here and are blocked by SentinelGate. It shares no code with
the real gateway (so it can never become a bypass), listens on 127.0.0.1 only, and
is started only on request: `python scripts/local.py up --insecure-demo`.
"""
