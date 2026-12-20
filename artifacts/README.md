# Kavach Artifacts Archive

Repository archive of audit reports, security reviews, and browser verification captures.

## Contents

- `AUDIT.md` — Full repository architecture, PostgreSQL RLS, and implementation audit.
- `security-review/walkthrough.md` — OWASP Top 10 / ASVS v4.0 security review summary and remediation verification.
- `sessions/<session-id>/` — Preserved UI verification screenshots (`screenshots/`) and captured logs (`logs/`) archived from past verification runs.

## Syncing Future Session Artifacts

Runtime session artifacts created under `.aistudio/artifacts/brain/` can be moved into `artifacts/sessions/` at any time with:

```bash
make sync-artifacts
```

Or directly:

```bash
./scripts/sync-artifacts.sh
```
