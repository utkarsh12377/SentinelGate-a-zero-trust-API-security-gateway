# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-compile -r requirements.txt \
 && useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin sentinel

COPY alembic.ini ./
COPY migrations ./migrations
COPY sentinelgate ./sentinelgate

# Never run as root inside the container.
USER 10001:10001
EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --start-period=15s --retries=3 \
  CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]

# --no-proxy-headers: the gateway decides itself whether to trust X-Forwarded-For.
CMD ["uvicorn", "sentinelgate.main:create_app", "--factory", \
     "--host", "0.0.0.0", "--port", "8000", \
     "--no-proxy-headers", "--no-server-header", "--timeout-keep-alive", "5"]
