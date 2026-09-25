# SentinelGate

Plug-in API security for student startups and small teams.

SentinelGate is a zero-trust API security gateway that sits in front of any backend API.
It authenticates every request, blocks common JWT and protocol attacks, and shows blocked
attacks on a live dashboard.

> Status: under active development. Features, demo steps and test results are added as
> each part of the project lands.

## What works so far

- Account registration and login with **Argon2id** password hashing (RFC 9106 parameters)
- **NIST SP 800-63B password policy**: 12+ characters, checked against 46k breached passwords
- Mass-assignment protection: public registration can never create an admin
- Login errors that do not reveal whether an account exists (same response, same hashing cost)
- Admin accounts created only through a CLI command
- Fail-closed behaviour: if PostgreSQL or Redis is down, requests get a generic `503`

## Quick start

### Option A: Windows without Docker (native mode)

Requires Python 3.12+ and about 450 MB of disk space for portable PostgreSQL, Redis and Nginx.
Nothing is installed system-wide and no admin rights are needed.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt

python scripts/setup.py          # TLS certificates + random secrets in .env (both gitignored)
python scripts/local.py install  # download + SHA-256-verify portable binaries into .local/
python scripts/local.py init     # create the database cluster
python scripts/local.py up       # start everything (Ctrl+C to stop the app processes)
```

Create the first admin in another terminal:

```powershell
python scripts/local.py cli create-admin --username admin
```

Stop the background database services with `python scripts/local.py stop`.

### Option B: Docker Compose (Linux / macOS / CI)

```bash
python scripts/setup.py
docker compose up --build
docker compose exec gateway python -m sentinelgate.cli create-admin --username admin
```

## Running the tests

```powershell
python scripts/local.py test          # starts PostgreSQL/Redis if needed, then runs pytest
python scripts/local.py test --cov    # with coverage
```

Tests use a separate `sentinelgate_test` database and Redis database 15, and refuse to
run against anything else.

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
