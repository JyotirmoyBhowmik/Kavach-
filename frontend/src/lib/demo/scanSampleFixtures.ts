import type { ScannerType } from '../../types/api';

export const SCAN_SAMPLE_FIXTURES: Record<ScannerType, { filename: string; content: string }> = {
  csv: {
    filename: 'perimeter-findings.csv',
    content: [
      'asset_name,hostname,ip,asset_type,environment,vulnerability_id,title,severity,cvss_score,port,protocol,location,remediation,evidence',
      'edge-api-gateway-01,gw-01.example.internal,203.0.113.10,host,prod,CVE-2024-21626,runc container breakout via leaked file descriptor,critical,8.6,443,tcp,/usr/bin/runc,Upgrade runc to 1.1.12+,runc 1.1.9 detected',
      'edge-api-gateway-01,gw-01.example.internal,203.0.113.10,host,prod,CVE-2024-6387,OpenSSH regreSSHion signal handler race condition,high,8.1,22,tcp,sshd,Upgrade OpenSSH to 9.8p1+,SSH-2.0-OpenSSH_9.3p1',
      'bad-ip-row,broken.internal,999.999.1.1,host,staging,CVE-2024-0001,Invalid IP row captured in error log,medium,5.3,80,tcp,/,Fix IP,n/a',
    ].join('\n'),
  },
  nessus: {
    filename: 'weekly-perimeter.nessus',
    content: `<?xml version="1.0" encoding="UTF-8"?>
<NessusClientData_v2>
  <Report name="Weekly Perimeter Scan">
    <ReportHost name="gw-01.example.internal">
      <HostProperties>
        <tag name="host-ip">203.0.113.10</tag>
        <tag name="host-fqdn">gw-01.example.internal</tag>
        <tag name="operating-system">Ubuntu Linux 22.04</tag>
      </HostProperties>
      <ReportItem port="443" svc_name="https" protocol="tcp" severity="3" pluginID="195060" pluginName="TLS 1.0 / 1.1 Deprecated Protocol Enabled">
        <risk_factor>High</risk_factor>
        <cve>CVE-2023-4863</cve>
        <plugin_output>Accepted TLSv1.1 cipher ECDHE-RSA-AES128-SHA</plugin_output>
      </ReportItem>
      <ReportItem port="443" svc_name="https" protocol="tcp" severity="2" pluginID="142960" pluginName="HSTS Missing From HTTPS Server">
        <risk_factor>Medium</risk_factor>
        <plugin_output>Strict-Transport-Security header not returned</plugin_output>
      </ReportItem>
    </ReportHost>
    <ReportHost name="10.24.80.15">
      <HostProperties>
        <tag name="host-ip">10.24.80.15</tag>
        <tag name="host-fqdn">bastion-02.example.internal</tag>
      </HostProperties>
      <ReportItem port="22" svc_name="ssh" protocol="tcp" severity="3" pluginID="199201" pluginName="OpenSSH Pre-Auth Race Condition">
        <risk_factor>High</risk_factor>
        <cve>CVE-2024-6387</cve>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>`,
  },
  trivy: {
    filename: 'trivy-ledger-image.json',
    content: JSON.stringify(
      {
        SchemaVersion: 2,
        ArtifactName: 'ghcr.io/example/ledger-reconciler:2.4.1',
        ArtifactType: 'container_image',
        Results: [
          {
            Target: 'ghcr.io/example/ledger-reconciler:2.4.1 (alpine 3.19.1)',
            Vulnerabilities: [
              {
                VulnerabilityID: 'CVE-2024-4741',
                PkgName: 'openssl',
                InstalledVersion: '3.1.4-r5',
                FixedVersion: '3.1.6-r0',
                Title: 'openssl: Use after free with SSL_free_buffers',
                Severity: 'HIGH',
              },
              {
                VulnerabilityID: 'CVE-2024-3094',
                PkgName: 'xz-libs',
                InstalledVersion: '5.6.0-r0',
                FixedVersion: '5.6.2-r0',
                Title: 'xz: malicious backdoor in liblzma',
                Severity: 'CRITICAL',
              },
            ],
            Misconfigurations: [
              {
                ID: 'DS002',
                Title: "Image user should not be 'root'",
                Message: 'Specify a non-root USER instruction in Dockerfile.',
                Severity: 'HIGH',
                Status: 'FAIL',
              },
            ],
          },
        ],
      },
      null,
      2,
    ),
  },
  nuclei: {
    filename: 'nuclei-edge.jsonl',
    content: [
      '{"template-id":"http-missing-security-headers","info":{"name":"Missing Content-Security-Policy Header","severity":"low"},"host":"https://id.example.internal","matched-at":"https://id.example.internal/login","ip":"203.0.113.14","matcher-name":"content-security-policy"}',
      '{"template-id":"cve-2024-27198","info":{"name":"JetBrains TeamCity Authentication Bypass","severity":"critical","classification":{"cve-id":["CVE-2024-27198"]}},"host":"https://ci.example.internal:8443","matched-at":"https://ci.example.internal:8443/hax","ip":"203.0.113.42"}',
      '{malformed-jsonl-line',
    ].join('\n'),
  },
  sarif: {
    filename: 'semgrep-settlement.sarif',
    content: JSON.stringify(
      {
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'Semgrep',
                rules: [
                  {
                    id: 'python.sqlalchemy.security.raw-sql-format',
                    shortDescription: { text: 'Potential SQL Injection via formatted SQL query' },
                    properties: { 'security-severity': '8.8' },
                  },
                  {
                    id: 'python.lang.security.audit.weak-hash',
                    shortDescription: { text: 'Use of weak MD5 hash function' },
                    properties: { 'security-severity': '5.3' },
                  },
                ],
              },
            },
            versionControlProvenance: [
              { repositoryUri: 'https://github.com/example/card-settlement-api.git' },
            ],
            results: [
              {
                ruleId: 'python.sqlalchemy.security.raw-sql-format',
                level: 'error',
                message: { text: 'Formatted SQL query detected in ledger lookup endpoint.' },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'app/repositories/ledger.py' },
                      region: { startLine: 74 },
                    },
                  },
                ],
              },
              {
                ruleId: 'python.lang.security.audit.weak-hash',
                level: 'warning',
                message: { text: 'MD5 digest used for cache key generation.' },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'app/services/cache.py' },
                      region: { startLine: 29 },
                    },
                  },
                ],
              },
            ],
          },
        ],
      },
      null,
      2,
    ),
  },
  nmap: {
    filename: 'internal-discovery.xml',
    content: `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" version="7.95">
  <host>
    <status state="up" />
    <address addr="10.20.1.15" addrtype="ipv4" />
    <hostnames><hostname name="app-prod-01.internal" type="PTR" /></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" />
        <service name="ssh" product="OpenSSH" version="9.3p1" />
        <script id="vulners" output="CVE-2024-6387 8.1" />
      </port>
    </ports>
  </host>
</nmaprun>`,
  },
};

export const MALFORMED_XXE_SAMPLE = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<NessusClientData_v2><Report><ReportHost name="&xxe;"/></Report></NessusClientData_v2>`;
