# Kavach Collector

Small, non-root Python Docker agent that runs inside private networks with **outbound HTTPS only** and **zero inbound ports**.

## Capabilities

- **One-Time Enrollment & Rotating Credentials**: Exchanges a single-use enrollment token for a scoped, rotating API key and HMAC signing secret stored with `0600` permissions in `KAVACH_STATE_DIR`.
- **Signed Config Verification**: Verifies the server's HMAC-SHA256 signature and monotonic `config_version` before applying remote configuration updates.
- **Folder Watcher**: Watches `/watch` (path-confined, symlinks rejected) for new **Nessus**, **Trivy**, **Nuclei**, **SARIF**, and **CSV** scan reports and uploads them with deterministic `Idempotency-Key` headers.
- **Local Connector Runner**: Runs configured private-network connectors locally and pushes **normalized canonical batches** (never raw vendor payloads).
- **Durable Disk Buffering**: Persists pending uploads in a local SQLite WAL queue (`KAVACH_BUFFER_DIR`) with exponential backoff + `Retry-After` support.
- **1-Minute Heartbeat**: Reports agent version, host metadata, and local queue depth every 60 seconds.
- **Optional mTLS**: Supports client certificate authentication via `KAVACH_MTLS_CERT_PATH`, `KAVACH_MTLS_KEY_PATH`, and `KAVACH_CA_BUNDLE_PATH`.

## Build

```bash
docker build -t kavach-collector:latest ./collector
```

## Run (Outbound HTTPS Only)

```bash
docker run -d --name kavach-collector --restart unless-stopped \
  -e KAVACH_SERVER_URL="https://api.kavach.example.com" \
  -e KAVACH_ENROLLMENT_TOKEN="kvc_enroll_..." \
  -v kavach_collector_state:/var/lib/kavach-collector \
  -v /path/to/scans:/watch:ro \
  kavach-collector:latest
```

### Optional mTLS

```bash
docker run -d --name kavach-collector --restart unless-stopped \
  -e KAVACH_SERVER_URL="https://api.kavach.example.com" \
  -e KAVACH_ENROLLMENT_TOKEN="kvc_enroll_..." \
  -e KAVACH_MTLS_CERT_PATH="/certs/client.crt" \
  -e KAVACH_MTLS_KEY_PATH="/certs/client.key" \
  -e KAVACH_CA_BUNDLE_PATH="/certs/ca.crt" \
  -v /path/to/certs:/certs:ro \
  -v kavach_collector_state:/var/lib/kavach-collector \
  -v /path/to/scans:/watch:ro \
  kavach-collector:latest
```
