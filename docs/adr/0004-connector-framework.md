# ADR-0004: Pluggable Connector & Outbound-Only Private Collector Framework

- **Status**: Accepted
- **Date**: 2026-11-18

## Context
Organizations run heterogeneous vulnerability tools spanning SaaS APIs (Tenable.io, CrowdStrike Falcon), cloud-native services (AWS Inspector2, Microsoft Defender), custom internal APIs, CI/CD static scan artifacts (SARIF, Trivy, Nuclei), and private-network scanners that cannot be reached from the public internet.

## Decision
Implement a unified **Connector Framework** (`backend/app/services/connectors/`) paired with an **outbound-only Kavach Collector** (`collector/`):
1. **Standardized Connector Contract**: Every connector implements `test_connection()` and resumable `sync(cursor, time_budget)` returning canonical `(NormalizedAsset, NormalizedFinding)` records that flow through one shared pipeline: **Identity Resolution (`asset_identifiers`) -> Multi-Source Finding Reconciliation (`finding_sources`) -> Threat Intel Enrichment -> 0–100 Risk Scoring**.
2. **Envelope Credential Encryption**: All connector secrets are encrypted with **AES-256-GCM** (`CredentialEncryptionService`) using versioned key IDs (`ENCRYPTION_KEY` + `ENCRYPTION_PREVIOUS_KEYS`) and `tenant_id` bound as Additional Authenticated Data (AAD). Plaintext credentials are never returned by any API endpoint.
3. **SSRF & Injection Protection**: Built-in connectors pin strict HTTPS host allowlists (e.g., `cloud.tenable.com`, CrowdStrike's 4 regional clouds); the Generic Connector blocks RFC 1918/loopback/link-local metadata IPs, enforces HTTPS, and evaluates field mappings via an AST-free safe JSONPath evaluator (`safe_jsonpath.py`, zero `eval()`).
4. **Private-Network Collector**: Customers deploy a lightweight outbound-only Docker agent (`collector/`) enrolled with a one-time token that exchanges for rotating API/HMAC credentials and optional mTLS, buffering offline batches in local SQLite WAL.

## Consequences
- **Positive**: Adding a new vendor requires only an adapter producing canonical records; deduplication ("Seen by Tenable, CrowdStrike"), conflict preservation, and stale-source guards apply uniformly across all sources; zero inbound customer firewall ports required.
- **Negative**: Vendor pagination and rate-limit quirks must fit within checkpointed cursor state to resume cleanly across serverless invocations.
