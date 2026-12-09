"""Windows runner: start, stop and test the whole SentinelGate stack.

Downloads pinned, checksum-verified portable builds of PostgreSQL, Redis and Nginx
into .local/ (gitignored), and starts the whole stack as local processes bound to
127.0.0.1 only. No installers and no admin rights are needed.

Run from the repository root, after `python scripts/setup.py`:

    python scripts/local.py install      download + verify + extract binaries (once)
    python scripts/local.py init         create the PostgreSQL cluster and databases (once)
    python scripts/local.py start        start PostgreSQL and Redis in the background
    python scripts/local.py migrate      apply database migrations
    python scripts/local.py up           start everything; Ctrl+C stops the app processes
    python scripts/local.py up --insecure-demo   ...plus the vulnerable comparison target
    python scripts/local.py simulate [ARGS]      run the attack simulator (see --help)
    python scripts/local.py stop         stop PostgreSQL and Redis
    python scripts/local.py status
    python scripts/local.py render-nginx --out DIR --mime-types FILE   (CI / Linux)
    python scripts/local.py test [ARGS]  run pytest against the local services
    python scripts/local.py cli ARGS     run the gateway admin CLI
                                         e.g.  cli create-admin --username admin

On Linux/macOS, install PostgreSQL and Redis with your package manager instead and
point SG_DATABASE_URL / SG_REDIS_URL at them (this is what CI does).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCAL = ROOT / ".local"
DOWNLOADS = LOCAL / "downloads"
LOGS = LOCAL / "logs"
RUN = LOCAL / "run"
DATA = LOCAL / "data"
ENV_FILE = ROOT / ".env"

PG_PORT = 5433
REDIS_PORT = 6380
GATEWAY_PORT = 8000
BACKEND_PORT = 8001
HTTP_PORT = 8080
HTTPS_PORT = 8443
INSECURE_DEMO_PORT = 8081
NGINX_TEMPLATES = ROOT / "nginx"
DASHBOARD_DIST = ROOT / "dashboard" / "dist"
# Local HSTS lifetime is kept short (1 day) so a dev certificate on "localhost" cannot
# pin other local projects to HTTPS for a year. Production should use >= 31536000.
LOCAL_HSTS_MAX_AGE = 86400

IS_WINDOWS = os.name == "nt"
DETACHED = 0x00000008 | 0x00000200 if IS_WINDOWS else 0  # DETACHED_PROCESS | NEW_PROCESS_GROUP
NEW_GROUP = 0x00000200 if IS_WINDOWS else 0  # Ctrl+C in this console won't reach children


@dataclass(frozen=True)
class Binary:
    name: str
    url: str
    sha256: str
    zip_prefix: str  # folder inside the zip that is extracted
    keep: tuple[str, ...] = ()  # sub-paths to keep (empty = everything)

    @property
    def archive(self) -> Path:
        return DOWNLOADS / self.url.rsplit("/", 1)[1]

    @property
    def home(self) -> Path:
        return LOCAL / self.name


# Checksums: PostgreSQL from EnterpriseDB's published .sha256, Redis from the GitHub
# release digest, Nginx computed after verifying nginx.org's PGP signature.
BINARIES = (
    Binary(
        "postgres",
        "https://get.enterprisedb.com/postgresql/postgresql-17.12-4-windows-x64-binaries.zip",
        "a8cc32b7b87f849fe02f53a07a08f5f3fea1941bd607d347f1454e0502806a08",
        "pgsql/",
        keep=("bin/", "lib/", "share/"),
    ),
    Binary(
        "redis",
        "https://github.com/redis-windows/redis-windows/releases/download/8.12.2/"
        "Redis-8.12.2-Windows-x64-msys2.zip",
        "885bbe7c561448d65b7330a74b173a215a9003ef6299eaf765d6e0f9f775c16a",
        "Redis-8.12.2-Windows-x64-msys2/",
    ),
    Binary(
        "nginx",
        "https://nginx.org/download/nginx-1.30.9.zip",
        "db2abd0f1a9fcee92a07ecaeb929a721fe40efe1171ea8cecb3317297791559a",
        "nginx-1.30.9/",
    ),
)
BY_NAME = {b.name: b for b in BINARIES}


# --------------------------------------------------------------------------- helpers


def fail(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)
    sys.exit(1)


def load_env() -> dict[str, str]:
    if not ENV_FILE.exists():
        fail(".env not found. Run:  python scripts/setup.py")
    values: dict[str, str] = {}
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    return values


def child_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {**os.environ, **load_env()}
    env["PYTHONPATH"] = os.pathsep.join(
        str(ROOT / p) for p in ("gateway", "demo-backend", "attack-simulator")
    )
    env["PYTHONUNBUFFERED"] = "1"
    if extra:
        env.update(extra)
    return env


def port_open(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def wait_for_port(port: int, name: str, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if port_open(port):
            return
        time.sleep(0.3)
    fail(f"{name} did not start on port {port}; see {LOGS}")


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def exe(binary: str, *parts: str) -> Path:
    path = BY_NAME[binary].home.joinpath(*parts)
    if not path.exists():
        fail(f"{path} missing. Run:  python scripts/local.py install")
    return path


# --------------------------------------------------------------------------- install


def download(binary: Binary) -> None:
    if binary.archive.exists() and sha256_of(binary.archive) == binary.sha256:
        return
    DOWNLOADS.mkdir(parents=True, exist_ok=True)
    print(f"downloading {binary.url}")
    tmp = binary.archive.with_suffix(".part")
    with urllib.request.urlopen(binary.url, timeout=60) as resp, tmp.open("wb") as out:  # noqa: S310
        shutil.copyfileobj(resp, out, 1 << 20)
    tmp.replace(binary.archive)
    actual = sha256_of(binary.archive)
    if actual != binary.sha256:
        binary.archive.unlink()
        fail(f"checksum mismatch for {binary.name}: expected {binary.sha256}, got {actual}")


def extract(binary: Binary) -> None:
    if binary.home.exists():
        return
    print(f"extracting {binary.name}")
    staging = binary.home.with_name(binary.name + ".partial")
    shutil.rmtree(staging, ignore_errors=True)
    with zipfile.ZipFile(binary.archive) as zf:
        for member in zf.infolist():
            if not member.filename.startswith(binary.zip_prefix):
                continue
            rel = member.filename[len(binary.zip_prefix) :]
            if not rel or (binary.keep and not rel.startswith(binary.keep)):
                continue
            target = (staging / rel).resolve()
            if not target.is_relative_to(staging.resolve()):  # zip-slip guard
                fail(f"unsafe path in archive: {member.filename}")
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)
    staging.rename(binary.home)


def cmd_install(_: argparse.Namespace) -> None:
    if not IS_WINDOWS:
        fail(
            "the portable binaries are Windows builds; on Linux/macOS install PostgreSQL "
            "and Redis with your package manager and set SG_DATABASE_URL / SG_REDIS_URL"
        )
    for binary in BINARIES:
        download(binary)
        print(f"verified {binary.archive.name} (sha256 {binary.sha256[:16]}...)")
        extract(binary)
    print("binaries ready in .local/")


# --------------------------------------------------------------------------- postgres

PG_DATA = DATA / "postgres"


def pg_env() -> dict[str, str]:
    env = load_env()
    return {**os.environ, "PGPASSWORD": env["POSTGRES_PASSWORD"], "PGCONNECT_TIMEOUT": "5"}


def cmd_init(_: argparse.Namespace) -> None:
    env = load_env()
    if (PG_DATA / "PG_VERSION").exists():
        print("PostgreSQL cluster already initialised")
    else:
        PG_DATA.parent.mkdir(parents=True, exist_ok=True)
        pwfile = RUN / "pg-initdb.pw"
        RUN.mkdir(parents=True, exist_ok=True)
        pwfile.write_text(env["POSTGRES_PASSWORD"], encoding="utf-8")
        try:
            subprocess.run(
                [
                    str(exe("postgres", "bin", "initdb.exe")),
                    "-D",
                    str(PG_DATA),
                    "-U",
                    env["POSTGRES_USER"],
                    "--auth=scram-sha-256",
                    f"--pwfile={pwfile}",
                    "-E",
                    "UTF8",
                    "--no-locale",
                ],
                check=True,
            )
        finally:
            pwfile.unlink(missing_ok=True)
        with (PG_DATA / "postgresql.conf").open("a", encoding="utf-8") as conf:
            conf.write(
                "\n# --- SentinelGate native mode ---\n"
                "listen_addresses = '127.0.0.1'\n"
                f"port = {PG_PORT}\n"
                "password_encryption = scram-sha-256\n"
                "max_connections = 50\n"
            )
    start_postgres()
    if not re.fullmatch(r"[a-z_][a-z0-9_]{0,50}", env["POSTGRES_DB"]):
        fail("POSTGRES_DB must be a simple lowercase identifier")
    for db in (env["POSTGRES_DB"], env["POSTGRES_DB"] + "_test"):
        # The name is passed as a psql variable and quoted by psql (:'name'), not
        # formatted into the SQL text.
        exists = subprocess.run(
            [
                str(exe("postgres", "bin", "psql.exe")),
                "-h",
                "127.0.0.1",
                "-p",
                str(PG_PORT),
                "-U",
                env["POSTGRES_USER"],
                "-d",
                "postgres",
                "-tA",
                "-v",
                f"name={db}",
                "-f",
                "-",
            ],
            input="SELECT 1 FROM pg_database WHERE datname = :'name';\n",
            env=pg_env(),
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        if exists != "1":
            subprocess.run(
                [
                    str(exe("postgres", "bin", "createdb.exe")),
                    "-h",
                    "127.0.0.1",
                    "-p",
                    str(PG_PORT),
                    "-U",
                    env["POSTGRES_USER"],
                    db,
                ],
                env=pg_env(),
                check=True,
            )
            print(f"created database {db}")
    print("init complete")


def start_postgres() -> None:
    if port_open(PG_PORT):
        return
    if not (PG_DATA / "PG_VERSION").exists():
        fail("PostgreSQL cluster missing. Run:  python scripts/local.py init")
    LOGS.mkdir(parents=True, exist_ok=True)
    # Every std handle is redirected: the server process inherits them from pg_ctl,
    # and an inherited console pipe would keep the calling shell waiting forever.
    with (LOGS / "pg_ctl.log").open("ab") as ctl_log:
        result = subprocess.run(
            [
                str(exe("postgres", "bin", "pg_ctl.exe")),
                "-D",
                str(PG_DATA),
                "-l",
                str(LOGS / "postgres.log"),
                "-w",
                "start",
            ],
            check=False,
            creationflags=NEW_GROUP,
            stdin=subprocess.DEVNULL,
            stdout=ctl_log,
            stderr=subprocess.STDOUT,
        )
    if result.returncode != 0:
        fail(f"pg_ctl start failed; see {LOGS / 'pg_ctl.log'} and {LOGS / 'postgres.log'}")
    wait_for_port(PG_PORT, "PostgreSQL")
    print(f"PostgreSQL running on 127.0.0.1:{PG_PORT}")


def stop_postgres() -> None:
    if not port_open(PG_PORT):
        return
    subprocess.run(
        [str(exe("postgres", "bin", "pg_ctl.exe")), "-D", str(PG_DATA), "-m", "fast", "-w", "stop"],
        check=False,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    print("PostgreSQL stopped")


# --------------------------------------------------------------------------- redis

REDIS_DATA = DATA / "redis"


def start_redis() -> None:
    if port_open(REDIS_PORT):
        return
    env = load_env()
    REDIS_DATA.mkdir(parents=True, exist_ok=True)
    RUN.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    # The msys2 build mis-parses "C:/..." paths, so Redis runs inside its data folder
    # and every path it sees is relative. The file holds the password; .local/ is gitignored.
    conf = REDIS_DATA / "redis.conf"
    conf.write_text(
        "\n".join(
            [
                "bind 127.0.0.1",
                f"port {REDIS_PORT}",
                "protected-mode yes",
                f"requirepass {env['REDIS_PASSWORD']}",
                "dir ./",
                'save ""',
                "appendonly no",
                "maxmemory 256mb",
                # Never silently evict rate-limit or replay keys; fail closed instead.
                "maxmemory-policy noeviction",
                "",
            ]
        ),
        encoding="utf-8",
    )
    log = (LOGS / "redis.log").open("ab")
    proc = subprocess.Popen(
        [str(exe("redis", "redis-server.exe")), conf.name],
        stdout=log,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
        cwd=REDIS_DATA,
        creationflags=DETACHED,
    )
    (RUN / "redis.pid").write_text(str(proc.pid))
    wait_for_port(REDIS_PORT, "Redis")
    print(f"Redis running on 127.0.0.1:{REDIS_PORT}")


def stop_redis() -> None:
    if not port_open(REDIS_PORT):
        return
    env = {**os.environ, "REDISCLI_AUTH": load_env()["REDIS_PASSWORD"]}
    subprocess.run(
        [str(exe("redis", "redis-cli.exe")), "-p", str(REDIS_PORT), "shutdown", "nosave"],
        env=env,
        check=False,
        capture_output=True,
    )
    (RUN / "redis.pid").unlink(missing_ok=True)
    print("Redis stopped")


# --------------------------------------------------------------------------- app processes


def python_cmd(*args: str) -> list[str]:
    return [sys.executable, *args]


def kill_app_processes() -> None:
    """Stop app processes left behind if `up` was killed abruptly (e.g. terminal closed)."""
    for pid_file in RUN.glob("*.app.pid"):
        pid = pid_file.read_text().strip()
        if pid.isdigit():
            subprocess.run(
                ["taskkill", "/PID", pid, "/T", "/F"] if IS_WINDOWS else ["kill", pid],
                check=False,
                capture_output=True,
            )
            print(f"stopped {pid_file.name.removesuffix('.app.pid')} (pid {pid})")
        pid_file.unlink(missing_ok=True)


def cmd_start(_: argparse.Namespace) -> None:
    start_postgres()
    start_redis()


def cmd_stop(_: argparse.Namespace) -> None:
    kill_app_processes()
    stop_redis()
    stop_postgres()


SERVICES = (
    ("PostgreSQL", PG_PORT),
    ("Redis", REDIS_PORT),
    ("gateway", GATEWAY_PORT),
    ("demo-backend", BACKEND_PORT),
    ("nginx (https)", HTTPS_PORT),
)


def cmd_status(_: argparse.Namespace) -> None:
    for name, port in SERVICES:
        state = "up" if port_open(port) else "down"
        print(f"{name:<14} 127.0.0.1:{port:<6} {state}")


def cmd_migrate(_: argparse.Namespace) -> None:
    cmd_start(_)
    subprocess.run(
        python_cmd("-m", "alembic", "-c", str(ROOT / "gateway" / "alembic.ini"), "upgrade", "head"),
        env=child_env(),
        cwd=ROOT,
        check=True,
    )
    # The gateway refuses to issue tokens without an active signing key (fail closed).
    subprocess.run(
        python_cmd("-m", "sentinelgate.cli", "ensure-signing-key"),
        env=child_env(),
        cwd=ROOT,
        check=True,
    )


def cmd_cli(args: argparse.Namespace) -> None:
    cmd_start(args)
    result = subprocess.run(
        python_cmd("-m", "sentinelgate.cli", *args.rest), env=child_env(), cwd=ROOT, check=False
    )
    sys.exit(result.returncode)


def cmd_simulate(args: argparse.Namespace) -> None:
    result = subprocess.run(
        python_cmd("-m", "simulator", *args.rest), env=child_env(), cwd=ROOT, check=False
    )
    sys.exit(result.returncode)


def cmd_test(args: argparse.Namespace) -> None:
    cmd_start(args)
    result = subprocess.run(
        python_cmd("-m", "pytest", *args.rest), env=child_env(), cwd=ROOT, check=False
    )
    sys.exit(result.returncode)


def _pump(name: str, proc: subprocess.Popen[bytes]) -> None:
    if proc.stdout is None:
        return
    for raw in iter(proc.stdout.readline, b""):
        sys.stdout.write(f"[{name}] {raw.decode('utf-8', 'replace')}")
        sys.stdout.flush()


# --------------------------------------------------------------------------- nginx

NGINX_PREFIX = RUN / "nginx"
_PLACEHOLDER = re.compile(r"\{\{([A-Z_]+)\}\}")


def render_nginx(out_dir: Path, *, edge_secret: str, mime_types: Path, hsts_max_age: int) -> Path:
    """Fill the nginx/*.template files. The output holds the edge secret: keep it private."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,}", edge_secret):
        fail("SG_EDGE_SECRET must be at least 16 URL-safe characters (re-run scripts/setup.py)")
    values = {
        "MIME_TYPES": mime_types.as_posix(),
        "TLS_CERT": (ROOT / "secrets" / "tls" / "server.crt").as_posix(),
        "TLS_KEY": (ROOT / "secrets" / "tls" / "server.key").as_posix(),
        "DASHBOARD_ROOT": DASHBOARD_DIST.as_posix(),
        "CONF_DIR": out_dir.as_posix(),
        "GATEWAY": f"127.0.0.1:{GATEWAY_PORT}",
        "EDGE_SECRET": edge_secret,
        "HTTP_PORT": str(HTTP_PORT),
        "HTTPS_PORT": str(HTTPS_PORT),
        "SERVER_NAME": "localhost",
        "HSTS_MAX_AGE": str(hsts_max_age),
    }

    def substitute(match: re.Match[str]) -> str:
        if match.group(1) not in values:
            fail(f"unknown placeholder {{{{{match.group(1)}}}}} in nginx templates")
        return values[match.group(1)]

    out_dir.mkdir(parents=True, exist_ok=True)
    for template in sorted(NGINX_TEMPLATES.glob("*.template")):
        rendered = _PLACEHOLDER.sub(substitute, template.read_text(encoding="utf-8"))
        target = out_dir / template.name.removesuffix(".template")
        target.write_text(rendered, encoding="utf-8", newline="\n")
    return out_dir / "nginx.conf"


def nginx_cmd(*extra: str) -> list[str]:
    return [
        str(exe("nginx", "nginx.exe")),
        "-p", NGINX_PREFIX.as_posix() + "/",
        "-c", "conf/nginx.conf",
        *extra,
    ]  # fmt: skip


def prepare_nginx() -> None:
    render_nginx(
        NGINX_PREFIX / "conf",
        edge_secret=load_env()["SG_EDGE_SECRET"],
        mime_types=exe("nginx", "conf", "mime.types"),
        hsts_max_age=LOCAL_HSTS_MAX_AGE,
    )
    for sub in ("logs", "temp"):
        (NGINX_PREFIX / sub).mkdir(parents=True, exist_ok=True)
    check = subprocess.run(nginx_cmd("-t"), capture_output=True, text=True, check=False)
    if check.returncode != 0:
        fail("nginx configuration test failed:\n" + check.stderr)


def cmd_render_nginx(args: argparse.Namespace) -> None:
    """Render the config somewhere else (used by CI on Linux with the system nginx)."""
    out = Path(args.out).resolve()
    conf = render_nginx(
        out,
        edge_secret=args.edge_secret or load_env()["SG_EDGE_SECRET"],
        mime_types=Path(args.mime_types),
        hsts_max_age=args.hsts_max_age,
    )
    print(conf)


# --------------------------------------------------------------------------- up


def cmd_up(args: argparse.Namespace) -> None:
    for name, port in SERVICES[2:]:
        if port_open(port):
            fail(f"{name} port {port} is busy. Run `python scripts/local.py stop` first.")
    cmd_migrate(args)
    prepare_nginx()
    if not (DASHBOARD_DIST / "index.html").exists():
        print("note: dashboard not built yet (cd dashboard; npm ci; npm run build)")
    processes = {
        "gateway": python_cmd(
            "-m", "uvicorn", "sentinelgate.main:create_app", "--factory",
            "--host", "127.0.0.1", "--port", str(GATEWAY_PORT),
            # The gateway resolves client IPs itself and only trusts Nginx.
            "--no-proxy-headers", "--no-server-header",
        ),
        "demo-backend": python_cmd(
            "-m", "uvicorn", "demo_backend.app:create_app", "--factory",
            "--host", "127.0.0.1", "--port", str(BACKEND_PORT),
            "--no-server-header", "--no-access-log",
        ),
        "nginx": nginx_cmd(),
    }  # fmt: skip
    if getattr(args, "insecure_demo", False):
        # Deliberately vulnerable comparison target: loopback only, never by default.
        processes["insecure-demo"] = python_cmd(
            "-m", "uvicorn", "insecure_target.app:create_app", "--factory",
            "--host", "127.0.0.1", "--port", str(INSECURE_DEMO_PORT), "--no-access-log",
        )  # fmt: skip
        print(f"WARNING: insecure demo target enabled on http://127.0.0.1:{INSECURE_DEMO_PORT}")
    running: dict[str, subprocess.Popen[bytes]] = {}
    try:
        for name, command in processes.items():
            proc = subprocess.Popen(
                command,
                env=child_env(),
                cwd=ROOT,
                creationflags=NEW_GROUP,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            running[name] = proc
            (RUN / f"{name}.app.pid").write_text(str(proc.pid))
            threading.Thread(target=_pump, args=(name, proc), daemon=True).start()
        print(
            f"SentinelGate is starting on https://localhost:{HTTPS_PORT} "
            "(Ctrl+C stops the app processes)"
        )
        while all(p.poll() is None for p in running.values()):
            time.sleep(0.5)
        crashed = [n for n, p in running.items() if p.poll() is not None]
        print(f"process exited: {', '.join(crashed)}")
    except KeyboardInterrupt:
        print("\nstopping...")
    finally:
        if "nginx" in running:  # graceful: lets the master stop its worker processes
            subprocess.run(nginx_cmd("-s", "quit"), check=False, capture_output=True)
        for proc in running.values():
            if proc.poll() is None:
                proc.terminate()
        for proc in running.values():
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        for name in running:
            (RUN / f"{name}.app.pid").unlink(missing_ok=True)
        print("app processes stopped (PostgreSQL/Redis keep running; use `stop`).")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    handlers = {
        "install": cmd_install,
        "init": cmd_init,
        "start": cmd_start,
        "stop": cmd_stop,
        "status": cmd_status,
        "migrate": cmd_migrate,
        "up": cmd_up,
    }
    parsers = {name: sub.add_parser(name) for name in handlers}
    parsers["up"].add_argument(
        "--insecure-demo",
        action="store_true",
        help="also start the deliberately vulnerable demo on 127.0.0.1:8081",
    )
    render = sub.add_parser("render-nginx", help="render the nginx config into a directory")
    render.add_argument("--out", required=True)
    render.add_argument("--mime-types", required=True)
    render.add_argument("--edge-secret")
    render.add_argument("--hsts-max-age", type=int, default=LOCAL_HSTS_MAX_AGE)
    handlers["render-nginx"] = cmd_render_nginx
    passthrough = {"test": cmd_test, "cli": cmd_cli, "simulate": cmd_simulate}
    for name in passthrough:
        sub.add_parser(name, help="remaining arguments are passed through unchanged")
    # Pass-through commands forward every remaining argument (e.g. pytest's -q, -k ...).
    args, rest = parser.parse_known_args(argv)
    args.rest = rest
    if rest and args.command not in passthrough:
        parser.error(f"unrecognized arguments: {' '.join(rest)}")
    {**handlers, **passthrough}[args.command](args)


if __name__ == "__main__":
    main()
