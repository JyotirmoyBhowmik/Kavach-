FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends build-essential libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml ./
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install .

FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

RUN groupadd --gid 10001 kavach \
    && useradd --uid 10001 --gid kavach --shell /sbin/nologin --create-home kavach

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=kavach:kavach alembic.ini ./
COPY --chown=kavach:kavach alembic ./alembic
COPY --chown=kavach:kavach app ./app
COPY --chown=kavach:kavach scripts ./scripts

USER kavach

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
