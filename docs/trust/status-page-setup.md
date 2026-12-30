# External Status Page Setup & Legal Review Checklist

## Free Hosted Status Page (5-Minute Setup)
1. Pick a free-tier uptime monitor with public status page (e.g. **UptimeRobot**, **Better Stack**, or **Instatus**).
2. Add two HTTPS monitors (interval `5 min`, alert on 2 consecutive failures):
   - `Kavach API Liveness`: `https://api.kavach.jyotirmoyb.com/healthz` (expect HTTP `200`)
   - `Kavach API Readiness`: `https://api.kavach.jyotirmoyb.com/readyz` (expect HTTP `200`)
3. Map custom subdomain `status.kavach.jyotirmoyb.com` via CNAME and link it from the web footer & docs site.
4. Connect alert notifications to Slack/email matching `docs/security/incident-response-plan.md` SEV-2 escalation.

## Legal Counsel Review Checklist (Before Customer Signature)
- [ ] Review `docs/legal/dpa-and-subprocessors.md` for DPDP Act 2023 & GDPR Art. 28 compliance.
- [ ] Confirm subprocessor list matches actual production hosting (Vercel, Neon, GitHub, optional LLM provider).
- [ ] Confirm 72-hour breach notification clause and data deletion SLA match commercial MSA.
- [ ] Record sign-off date and counsel reviewer name in `docs/trust/soc2/`.
