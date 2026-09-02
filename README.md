# SentinelGate

Plug-in API security for student startups and small teams.

SentinelGate is a zero-trust API security gateway that sits in front of any backend API.
It authenticates every request, blocks common JWT and protocol attacks, and shows blocked
attacks on a live dashboard.

> Status: under active development. Setup, demo steps and test results are added as each
> part of the project lands.

## Repository layout

| Folder | Purpose |
| --- | --- |
| `gateway/` | FastAPI gateway: auth, JWT, DPoP, rate limiting, reverse proxy |
| `demo-backend/` | Sample API that the gateway protects |
| `dashboard/` | React live attack monitor |
| `attack-simulator/` | Localhost-only attack scenarios |
| `nginx/` | TLS termination, timeouts and request limits |
| `scripts/` | Local setup (keys, certificates, secrets) and native Windows runner |
| `tests/` | Unit and integration tests |
| `docs/` | Architecture, threat model and interview notes |

## License

MIT
