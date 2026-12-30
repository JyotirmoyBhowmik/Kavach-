# Incident Response Plan & Customer Notification Templates

## Severity Levels & Response SLAs
- **SEV-1 (Confirmed breach / cross-tenant leak / active exploit)**: Acknowledge `< 15m`, update every `2h`.
- **SEV-2 (Service outage / elevated auth failures)**: Acknowledge `< 30m`, update every `4h`.
- **SEV-3 (Degraded non-critical subsystem)**: Acknowledge `< 4h`.

## Containment Playbook
1. Activate kill switches (external EASM kill switch, revoke compromised API keys/tokens).
2. Rotate `SECRET_KEY`, `ENCRYPTION_KEY`, and affected connector credentials.
3. Preserve immutable `audit_logs` and PostgreSQL logs for forensic review.
4. Notify affected tenants within contractual / DPDP / GDPR windows (72 hours where required).

## Customer Notification Template
> **Subject:** [Kavach Security Notice] Incident Summary — `<INCIDENT_ID>`
>
> We detected `<BRIEF_SUMMARY>` affecting `<SCOPE>` between `<START_UTC>` and `<END_UTC>`.
> **Impact:** `<DATA_OR_SERVICE_IMPACT>`.
> **Actions Taken:** `<CONTAINMENT_AND_FIX>`.
> **Recommended Customer Action:** `<ACTION_OR_NONE>`.
> Next update by `<NEXT_UPDATE_UTC>`. Contact: `security@kavach.jyotirmoyb.com`.
