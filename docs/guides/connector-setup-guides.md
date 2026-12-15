# Vendor Connector Setup Guides (Least-Privilege Credentials)

All Kavach connectors enforce **read-only, least-privilege vendor credentials**, pin strict vendor HTTPS hostnames to prevent SSRF, and store secrets using **AES-256-GCM envelope encryption** (`ENCRYPTION_KEY`) bound to your `tenant_id`. Credentials are never returned by any Kavach API endpoint.

---

## 1. Tenable Vulnerability Management (Tenable.io)

### Least-Privilege Setup Steps
1. Sign in to **Tenable Vulnerability Management** (`https://cloud.tenable.com`) as an Administrator.
2. Navigate to **Settings → Access Control → Users** and create a dedicated service user (e.g., `kavach-vms-readonly@yourdomain.com`).
3. Assign the **Basic (`16`)** role (do **not** assign Administrator or Scan Manager) and grant **Can View** permission only on the target asset tags/groups you want Kavach to ingest.
4. Open the service user → **API Keys → Generate** to obtain:
   - `Access Key`
   - `Secret Key`
5. In Kavach → **Connectors → Add Connector**:
   - **Type**: `tenable`
   - **Base URL**: Locked to `https://cloud.tenable.com`
   - **Access Key** & **Secret Key**: Paste the generated keys.
   - **Schedule**: `every_6h` (or `daily`).
6. Click **Test Connection** (verifies read-only `/session` and export permissions), then **Save** and **Sync Now**.

### Security Notes
- Kavach requests **only** read/export endpoints (`/vulns/export`, `/assets/export`). Never grant scan launch, policy modification, or user administration rights to this key.
- Rotate Tenable API keys every 90 days in Tenable → update in Kavach → verify **Test Connection** → revoke the old key.

---

## 2. AWS Inspector2 (Cross-Account Read-Only IAM Role + Optional EventBridge)

Kavach **never** stores long-lived customer IAM access keys. Instead, Kavach assumes a dedicated cross-account read-only IAM role via `sts:AssumeRole` protected by a cryptographically random `ExternalId` (mitigating the confused-deputy attack).

### Least-Privilege Setup Steps
1. In Kavach → **Connectors → Add Connector → `aws_inspector`**, click **Generate External ID** and note the Kavach Platform Principal ARN shown in the UI (`AWS_KAVACH_PRINCIPAL_ARN`).
2. In each target AWS Account, open **IAM → Policies → Create Policy** (`KavachInspectorReadOnlyPolicy`):
   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Sid": "KavachInspector2ReadOnly",
         "Effect": "Allow",
         "Action": [
           "inspector2:ListFindings",
           "inspector2:BatchGetAccountStatus",
           "inspector2:ListCoverage"
         ],
         "Resource": "*"
       }
     ]
   }
   ```
3. Create an IAM Role (`KavachInspectorReadOnlyRole`) with this **Trust Policy** enforcing `sts:ExternalId`:
   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Principal": {
           "AWS": "<AWS_KAVACH_PRINCIPAL_ARN>"
         },
         "Action": "sts:AssumeRole",
         "Condition": {
           "StringEquals": {
             "sts:ExternalId": "<GENERATED_EXTERNAL_ID>"
           }
         }
       }
     ]
   }
   ```
4. Attach `KavachInspectorReadOnlyPolicy` to `KavachInspectorReadOnlyRole` (no write permissions, no `s3:*`, no `ec2:Modify*`).
5. Copy the Role ARN (`arn:aws:iam::<account-id>:role/KavachInspectorReadOnlyRole`), target AWS Regions (e.g., `us-east-1, ap-southeast-1`), and `ExternalId` into Kavach, click **Test Connection**, and save.
6. *(Optional Real-Time Push)*: Create an Amazon EventBridge rule matching `"source": ["aws.inspector2"]` targeting the Kavach webhook URL (`/api/v1/webhooks/aws-inspector/{tenant_id}/{connector_id}`) with an API Destination header carrying the generated HMAC webhook secret.

---

## 3. Microsoft Defender (Defender for Cloud + Defender Vulnerability Management / MDE)

### Least-Privilege Setup Steps
1. Open the **Microsoft Entra ID Admin Center** → **App registrations → New registration**:
   - Name: `Kavach-VMS-ReadOnly`
   - Supported account types: **Single tenant only**
   - Record the **Directory (tenant) ID** and **Application (client) ID**.
2. Create a client secret under **Certificates & secrets → New client secret** (set expiry to **90–180 days**) and copy the **Value**.
3. Grant **Read-Only Application Permissions**:
   - **For Defender Vulnerability Management / Endpoint (MDE)**:
     - Go to **API permissions → Add a permission → APIs my organization uses → WindowsDefenderATP → Application permissions** and select **only**:
       - `Vulnerability.Read.All`
       - `Machine.Read.All`
       - `Software.Read.All`
     - Click **Grant admin consent** (do **not** grant `Machine.Isolate`, `Machine.ReadWrite.All`, or `Ti.ReadWrite.All`).
   - **For Defender for Cloud (Azure Resource Graph)**:
     - On each target Azure Subscription (or Management Group), open **Access control (IAM) → Add role assignment**.
     - Assign the built-in **`Security Reader`** role (read-only) to the `Kavach-VMS-ReadOnly` Enterprise Application.
4. In Kavach → **Connectors → Add Connector → `microsoft_defender`**:
   - Enter `Entra Tenant ID`, `Client ID`, `Client Secret`, and choose enabled sources (`Defender for Cloud` and/or `Defender for Endpoint`).
   - Click **Test Connection**, save, and run an initial sync.

---

## 4. CrowdStrike Falcon Spotlight

### Least-Privilege Setup Steps
1. Sign in to the **CrowdStrike Falcon Console** as a Falcon Administrator.
2. Navigate to **Support and resources → Resources and tools → API clients and keys → Create API client**.
3. Enter client name `Kavach VMS Read-Only` and select **strictly read-only scopes**:
   - **Vulnerabilities (Spotlight)**: `Read` ✅ *(Write ❌)*
   - **Hosts**: `Read` ✅ *(Write ❌)*
   - Do **not** enable Real Time Response (RTR), Host Containment, Prevention Policies, or User Management scopes.
4. Click **Create** and copy:
   - `Client ID`
   - `Client Secret` (shown once)
   - Your Falcon Cloud region (`US-1`, `US-2`, `EU-1`, or `US-GovCloud`).
5. In Kavach → **Connectors → Add Connector → `crowdstrike`**:
   - Select your **Falcon Cloud** (Kavach locks API traffic strictly to CrowdStrike's official regional cloud hostname).
   - Paste `Client ID` and `Client Secret`, click **Test Connection**, and save.

### Important Stale-Finding Semantics
- CrowdStrike marks findings as `expired` when a Falcon sensor stops checking in for an extended period. Kavach intentionally maps `expired` → **`stale`** (never `fixed`) so an offline host never falsely closes an active vulnerability.
