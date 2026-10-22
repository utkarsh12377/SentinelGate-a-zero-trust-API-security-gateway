"""A small notes API that SentinelGate protects in the demo.

It is deliberately simple and keeps data in memory (it resets on restart). Its one
security job is to accept requests only when they carry a valid identity assertion
signed by the gateway, so it cannot be used directly even if its port is reachable.
"""
