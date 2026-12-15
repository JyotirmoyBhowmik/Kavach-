# Kavach VMS User Guide by Role

Kavach enforces least-privilege **Role-Based Access Control (RBAC)** across five roles. Every user sees only data inside their own tenant (enforced by PostgreSQL RLS) and—for `analyst` and `remediator` roles—only assets and findings belonging to their assigned **Groups**.

---

## Role Capability Matrix

| Capability | `tenant_admin` | `analyst` | `remediator` | `auditor` | `executive` |
| --- | :---: | :---: | :---: | :---: | :---: |
| Executive Dashboard (Read-Only KPIs) | Yes | Yes | No | Yes | Yes |
| Analyst Dashboard & Operational Charts | Yes | Yes | Scoped | Read-only | No |
| View & Filter Findings (List + Kanban) | Tenant-wide | Scoped groups | Scoped groups | Read-only | Read-only summary |
| Assign Findings & Bulk Triage | Yes | Yes | No | No | No |
| Transition `open → assigned → in_progress → fixed` | Yes | Yes | Yes (assigned) | No | No |
| Transition `fixed → verified` | Yes | Yes | No | No | No |
| Request Exception (`risk_accepted` / `false_positive`) | Yes | Yes | Yes | No | No |
| Approve/Reject Exception (Peer / 4-Eyes) | Yes (not own) | Yes (not own) | No | No | No |
| Upload Manual Scans (Nessus/Trivy/Nuclei/SARIF/CSV) | Yes | Yes | No | No | No |
| Export CSV / PDF Reports (Requester-only download) | Yes | Yes | Scoped CSV | Yes | Yes |
| Manage Users, Groups, Connectors, Integrations, SLA | Yes | No | No | Read-only metadata | No |
| View Immutable Audit Logs | Yes | No | No | Yes | No |

---

## 1. Tenant Administrator (`tenant_admin`)
- **Primary Focus**: Tenant governance, onboarding, connectors, integrations, SLA policy, and peer exception approvals.
- **Daily Workflow**:
  1. Monitor **Connectors** for failed sync alerts or offline private collectors.
  2. Review pending **Exceptions** submitted by analysts/remediators and approve or reject with an auditable decision note.
  3. Manage **API Keys**, **Jira/ServiceNow**, and **Outbound Webhooks** under **Integrations**.
  4. Review **Asset Match Candidates** when duplicate assets require manual merge/split approval.

## 2. Security Analyst (`analyst`)
- **Primary Focus**: Vulnerability triage, prioritization, verification of fixes, and scan ingestion.
- **Daily Workflow**:
  1. Open **Analyst Dashboard** to review open findings by severity, overdue SLA queue, and active **CISA KEV** exposures.
  2. Use **Findings & Remediation** saved filters (e.g., *Overdue Criticals*, *Unassigned KEV*) or switch to **Kanban View** by status.
  3. Click a finding to inspect its **0–100 Risk Score breakdown**, multi-source badges (*Seen by Tenable, CrowdStrike*), and timeline; assign to a user or squad, or click **Create Jira/ServiceNow Ticket**.
  4. After engineering marks a finding `fixed`, confirm remediation via rescan or evidence attachment and transition `fixed → verified`.
  5. Upload ad-hoc CI/pentest scans (`Nessus`, `Trivy`, `Nuclei`, `SARIF`, `CSV`) under **Scans**.

## 3. Remediator (`remediator`)
- **Primary Focus**: Fixing assigned vulnerabilities within SLA windows and attaching remediation proof.
- **Daily Workflow**:
  1. Open **Findings & Remediation** (pre-scoped to your squad's assets and assignments) and check your **In-App Notifications** bell for new assignments or approaching SLA alerts.
  2. Move assigned items from `assigned` → `in_progress` as patch work begins.
  3. Post status updates in **Comments** and attach patch evidence (up to 2 MB, e.g., PR screenshots, package upgrade logs).
  4. Once deployed, move the finding to `fixed` so an Analyst can verify it.
  5. If a compensating control applies or a finding is a false positive, submit an **Exception Request** with a detailed justification and expiry date (requires peer approval; auto-reopens on expiry).

## 4. Auditor (`auditor`)
- **Primary Focus**: Read-only compliance assurance, evidence collection, and immutable audit inspection.
- **Daily Workflow**:
  1. Inspect **Executive Dashboard** and toggle **Data Table View** for accessible, copyable compliance figures.
  2. Export point-in-time **CSV** and **PDF** summary reports (downloads are strictly restricted to the requesting user).
  3. Review **Audit Logs** to verify MFA logins, 4-eyes exception approvals, SLA policy changes, and access-denial events.
  4. Inspect connector schedules and integration health metadata (secrets are never visible).

## 5. Executive (`executive`)
- **Primary Focus**: High-level organizational cyber risk posture and SLA compliance tracking.
- **Daily Workflow**:
  1. Open the read-only **Executive Dashboard** to track **Open Findings by Severity**, **MTTR by Severity**, **SLA Compliance %**, **Overdue Count**, **Top 10 Risky Assets**, **90-Day New vs. Closed Trend**, and **Open KEV Findings**.
  2. Click **Data Table** on any chart for tabular inspection or screen-reader accessibility.
  3. Click **Export PDF Report** to download a concise executive risk & SLA brief for leadership reviews.
