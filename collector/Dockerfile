# syntax=docker/dockerfile:1.7
# Kavach Collector — Private-Network Agent (Outbound HTTPS Only, Zero Inbound Ports)

FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build
COPY requirements.txt .
RUN pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    KAVACH_STATE_DIR=/var/lib/kavach-collector \
    KAVACH_BUFFER_DIR=/var/lib/kavach-collector/buffer \
    KAVACH_WATCH_DIR=/watch

# Run strictly as an unprivileged non-root user; no EXPOSE directive (zero inbound ports).
RUN groupadd --gid 10001 collector \
    && useradd --uid 10001 --gid 10001 --home-dir /var/lib/kavach-collector --shell /usr/sbin/nologin collector \
    && mkdir -p /app /var/lib/kavach-collector/buffer /watch \
    && chown -R collector:collector /app /var/lib/kavach-collector /watch \
    && chmod 0700 /var/lib/kavach-collector /var/lib/kavach-collector/buffer

WORKDIR /app
COPY --from=builder /wheels /wheels
COPY requirements.txt .
RUN pip install --no-cache-dir --no-index --find-links=/wheels -r requirements.txt \
    && rm -rf /wheels

COPY --chown=collector:collector kavach_collector ./kavach_collector

USER 10001:10001

# Local process liveness check via heartbeat timestamp file (no HTTP listener / no open ports).
HEALTHCHECK --interval=60s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import os, time, sys; p='/var/lib/kavach-collector/heartbeat.ok'; sys.exit(0 if os.path.exists(p) and (time.time() - os.path.getmtime(p)) < 180 else 1)"

ENTRYPOINT ["python", "-m", "kavach_collector.main"]
