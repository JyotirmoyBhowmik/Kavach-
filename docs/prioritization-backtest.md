# Kavach 90-Day Prioritization Backtest

> **Status:** `awaiting_production_replay` — Run against a 90-day snapshot of tenant findings
> exported from PostgreSQL using `python -m app.services.prioritization_backtest --input-json ...`
> to populate live recall numbers. No production numbers are fabricated prior to execution.

## Methodology

1. Replay the last 90 days of findings with `is_kev=False` (no future KEV label leakage).
2. Score each finding using Kavach's exploit- and context-aware scorer (`app/services/risk_scoring.py`):
   - EPSS score, percentile, and 30-day trend
   - Public exploit indicators (Exploit-DB, Nuclei, Metasploit)
   - Agent runtime context (running service, listening port, public bind `0.0.0.0` / `::`)
   - Internet exposure from tags / cloud data and business criticality
   - Compensating controls (EDR / firewall state)
3. Compare the ranked list against CVEs that later entered the CISA KEV catalog within 90 days.
4. Report the percentage of future-KEV CVEs ranked inside the **top 10%**.

## Command

```bash
cd backend
python -m app.services.prioritization_backtest \
  --input-json /path/to/90d_findings.json \
  --output-md ../docs/prioritization-backtest.md
```
