# syntax=docker/dockerfile:1.7
# Multi-stage Debian 12 fixture container running the real Kavach Go endpoint agent.
# Uses a deterministic dpkg status fixture for openssl (no exploit code, no mirror flakiness).

FROM golang:1.24-bookworm AS builder
WORKDIR /src
COPY agent/go.mod ./
COPY agent/cmd ./cmd
COPY agent/internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/kavach-agent ./cmd/kavach-agent

FROM debian:12-slim
RUN mkdir -p /etc/kavach-agent /var/lib/kavach-agent/spool /opt/kavach-e2e \
    && chmod 0700 /etc/kavach-agent /var/lib/kavach-agent /var/lib/kavach-agent/spool

COPY --from=builder /out/kavach-agent /usr/local/bin/kavach-agent
COPY scripts/e2e/agent-debian12/set-openssl-version.sh /opt/kavach-e2e/set-openssl-version.sh
COPY scripts/e2e/agent-debian12/entrypoint.sh /opt/kavach-e2e/entrypoint.sh
RUN chmod 0755 /usr/local/bin/kavach-agent /opt/kavach-e2e/set-openssl-version.sh /opt/kavach-e2e/entrypoint.sh \
    && /opt/kavach-e2e/set-openssl-version.sh "3.0.11-1~deb12u1"

ENTRYPOINT ["/opt/kavach-e2e/entrypoint.sh"]
