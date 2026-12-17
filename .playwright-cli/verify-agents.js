async (page) => {
  const tenantId = '11111111-1111-1111-1111-111111111111';
  const groupId = '22222222-2222-2222-2222-222222222222';
  const asset1Id = '33333333-3333-3333-3333-333333333331';
  const asset2Id = '33333333-3333-3333-3333-333333333332';
  const agent1Id = '44444444-4444-4444-4444-444444444441';
  const agent2Id = '44444444-4444-4444-4444-444444444442';
  const token1Id = '55555555-5555-5555-5555-555555555551';
  const nowIso = new Date().toISOString();
  const staleIso = new Date(Date.now() - 45 * 60_000).toISOString();

  const user = {
    id: '66666666-6666-6666-6666-666666666666',
    tenant_id: tenantId,
    organization_id: tenantId,
    email: 'secops@acme.example',
    full_name: 'Asha Rao',
    role: 'admin',
    team_ids: [groupId],
    domain_ids: ['77777777-7777-7777-7777-777777777777'],
    group_ids: [groupId],
    mfa_enabled: true,
    mfa_enrollment_required: false,
    must_change_password: false,
    is_active: true,
    auth_provider: 'local',
    last_login_at: nowIso,
  };

  const tenant = { id: tenantId, name: 'Acme Security', slug: 'acme', is_active: true };
  const teams = [
    {
      id: groupId,
      organization_id: tenantId,
      tenant_id: tenantId,
      name: 'Platform Infrastructure',
      slug: 'platform-infra',
      description: 'Core production compute',
      member_ids: [user.id],
      created_at: nowIso,
    },
  ];
  const assets = [
    {
      id: asset1Id,
      organization_id: tenantId,
      owner_team_id: groupId,
      name: 'prod-web-01',
      type: 'server',
      hostname: 'prod-web-01.acme.internal',
      ip: '10.24.1.15',
      environment: 'production',
      criticality: 5,
      internet_exposed: true,
      tags: { role: 'edge-proxy', cloud: 'aws' },
      created_at: nowIso,
      updated_at: nowIso,
    },
    {
      id: asset2Id,
      organization_id: tenantId,
      owner_team_id: groupId,
      name: 'db-replica-02',
      type: 'database',
      hostname: 'db-replica-02.acme.internal',
      ip: '10.24.2.40',
      environment: 'production',
      criticality: 4,
      internet_exposed: false,
      tags: { engine: 'postgres' },
      created_at: nowIso,
      updated_at: nowIso,
    },
  ];

  let agents = [
    {
      id: agent1Id,
      tenant_id: tenantId,
      owner_group_id: groupId,
      asset_id: asset1Id,
      hostname: 'prod-web-01.acme.internal',
      status: 'active',
      version: '1.4.2',
      os_family: 'linux',
      os_name: 'Ubuntu',
      os_version: '24.04 LTS',
      os_arch: 'amd64',
      kernel_release: '6.8.0-45-generic',
      last_seen: nowIso,
      uptime_seconds: 86400,
      health_status: 'healthy',
      resource_use: { cpu_pct: 1.2, mem_mb: 34 },
      is_offline: false,
      offline_alerted_at: null,
      revoked_at: null,
      revoked_reason: null,
      config_version: 3,
      created_at: nowIso,
      updated_at: nowIso,
    },
    {
      id: agent2Id,
      tenant_id: tenantId,
      owner_group_id: groupId,
      asset_id: asset2Id,
      hostname: 'db-replica-02.acme.internal',
      status: 'offline',
      version: '1.4.1',
      os_family: 'linux',
      os_name: 'Debian',
      os_version: '12',
      os_arch: 'arm64',
      kernel_release: '6.1.0-21-arm64',
      last_seen: staleIso,
      uptime_seconds: 12400,
      health_status: 'degraded',
      resource_use: { cpu_pct: 2.8, mem_mb: 41 },
      is_offline: true,
      offline_alerted_at: staleIso,
      revoked_at: null,
      revoked_reason: null,
      config_version: 2,
      created_at: staleIso,
      updated_at: staleIso,
    },
  ];

  let tokens = [
    {
      id: token1Id,
      tenant_id: tenantId,
      owner_group_id: groupId,
      label: 'edge-fleet-bootstrap',
      max_uses: 10,
      uses_remaining: 8,
      expires_at: new Date(Date.now() + 2 * 3600_000).toISOString(),
      used_at: nowIso,
      revoked_at: null,
      allowed_cidr: '10.24.0.0/16',
      scope_config: {},
      created_at: nowIso,
      is_active: true,
    },
  ];

  const packages = [
    {
      id: 'pkg-1',
      ecosystem: 'deb',
      name: 'openssl',
      version: '3.0.13-0ubuntu3.4',
      release: null,
      epoch: null,
      arch: 'amd64',
      source: 'dpkg',
      purl: 'pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.4?arch=amd64',
      first_seen: nowIso,
      last_seen: nowIso,
    },
    {
      id: 'pkg-2',
      ecosystem: 'deb',
      name: 'nginx',
      version: '1.24.0-2ubuntu7.1',
      release: null,
      epoch: null,
      arch: 'amd64',
      source: 'dpkg',
      purl: 'pkg:deb/ubuntu/nginx@1.24.0-2ubuntu7.1?arch=amd64',
      first_seen: nowIso,
      last_seen: nowIso,
    },
    {
      id: 'pkg-3',
      ecosystem: 'pypi',
      name: 'cryptography',
      version: '43.0.1',
      release: null,
      epoch: null,
      arch: 'noarch',
      source: 'pip',
      purl: 'pkg:pypi/cryptography@43.0.1',
      first_seen: nowIso,
      last_seen: nowIso,
    },
  ];

  const ports = [
    {
      id: 'port-1',
      protocol: 'tcp',
      bind_address: '0.0.0.0',
      port: 443,
      process_name: 'nginx',
      pid: 1204,
      loopback_only: false,
      first_seen: nowIso,
      last_seen: nowIso,
    },
    {
      id: 'port-2',
      protocol: 'tcp',
      bind_address: '127.0.0.1',
      port: 22,
      process_name: 'sshd',
      pid: 912,
      loopback_only: true,
      first_seen: nowIso,
      last_seen: nowIso,
    },
  ];

  const checks = [
    {
      id: 'chk-1',
      check_id: 'CIS-5.2.1',
      benchmark: 'CIS Ubuntu 24.04 L1',
      title: 'Ensure permissions on /etc/ssh/sshd_config are configured',
      status: 'pass',
      expected: '0600 root:root',
      observed_summary: '0600 root:root',
      checked_at: nowIso,
    },
    {
      id: 'chk-2',
      check_id: 'CIS-3.4.2',
      benchmark: 'CIS Ubuntu 24.04 L1',
      title: 'Ensure ufw firewall default deny policy is enabled',
      status: 'fail',
      expected: 'default deny incoming',
      observed_summary: 'default allow incoming',
      checked_at: nowIso,
    },
  ];

  const consoleErrors = [];
  const pageErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', (err) => pageErrors.push(String(err)));

  await page.route('**/api/v1/**', async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname;
    const method = req.method();
    const fulfillJson = (status, body) =>
      route.fulfill({
        status,
        contentType: 'application/json',
        body: JSON.stringify(body),
      });

    if (path === '/api/v1/auth/refresh' && method === 'POST') {
      return fulfillJson(200, {
        access_token: 'mock-access-token',
        token_type: 'bearer',
        expires_in: 900,
        user,
      });
    }
    if (path === '/api/v1/auth/me') {
      return fulfillJson(200, {
        authenticated: true,
        user,
        tenant,
        role: 'admin',
        roles: ['admin'],
        domain_roles: {},
        group_roles: { [groupId]: 'admin' },
        mfa_enabled: true,
        mfa_enrollment_required: false,
        must_change_password: false,
      });
    }
    if (path === '/api/v1/teams') {
      return fulfillJson(200, { items: teams, total: teams.length, has_more: false });
    }
    if (path === '/api/v1/assets') {
      return fulfillJson(200, { items: assets, total: assets.length, has_more: false });
    }
    if (path === '/api/v1/agents' && method === 'GET') {
      return fulfillJson(200, { items: agents, total: agents.length, has_more: false });
    }
    if (path === '/api/v1/agents/alerts' && method === 'GET') {
      const offline = agents.filter((a) => a.status === 'offline' || a.is_offline);
      return fulfillJson(200, {
        items: offline.map((a) => ({
          agent_id: a.id,
          asset_id: a.asset_id,
          hostname: a.hostname,
          owner_group_id: a.owner_group_id,
          version: a.version,
          last_seen: a.last_seen,
          seconds_since_last_seen: 2700,
          message: 'No heartbeat for 45 minutes',
        })),
        total: offline.length,
      });
    }
    if (path === '/api/v1/agents/enrollment-tokens' && method === 'GET') {
      return fulfillJson(200, { items: tokens, total: tokens.length });
    }
    if (path === '/api/v1/agents/enrollment-tokens' && method === 'POST') {
      const body = req.postDataJSON();
      const created = {
        id: '55555555-5555-5555-5555-555555555559',
        tenant_id: tenantId,
        owner_group_id: body.owner_group_id,
        label: body.label,
        max_uses: body.max_uses,
        uses_remaining: body.max_uses,
        expires_at: new Date(Date.now() + body.expires_in_minutes * 60_000).toISOString(),
        used_at: null,
        revoked_at: null,
        allowed_cidr: body.allowed_cidr ?? null,
        scope_config: {},
        created_at: new Date().toISOString(),
        is_active: true,
      };
      tokens = [created, ...tokens];
      return fulfillJson(201, {
        token: created,
        enrollment_token: 'kav_enr_live_verify_9911',
      });
    }
    const revokeMatch = path.match(/^\/api\/v1\/agents\/([^/]+)\/revoke$/);
    if (revokeMatch && method === 'POST') {
      const targetId = revokeMatch[1];
      agents = agents.map((a) =>
        a.id === targetId
          ? { ...a, status: 'revoked', is_offline: false, revoked_at: new Date().toISOString() }
          : a,
      );
      return fulfillJson(200, agents.find((a) => a.id === targetId));
    }
    const invMatch = path.match(/^\/api\/v1\/assets\/([^/]+)\/inventory$/);
    if (invMatch && method === 'GET') {
      const search = (url.searchParams.get('search') || '').trim().toLowerCase();
      const eco = (url.searchParams.get('ecosystem') || '').trim().toLowerCase();
      const filteredPkgs = packages.filter(
        (p) =>
          (!eco || p.ecosystem === eco) &&
          (!search || p.name.toLowerCase().includes(search) || p.version.toLowerCase().includes(search)),
      );
      return fulfillJson(200, {
        asset_id: invMatch[1],
        latest_snapshot: {
          id: 'snap-1',
          snapshot_id: 'snap-uuid-1',
          agent_id: agent1Id,
          sequence: 14,
          snapshot_kind: 'full',
          state_hash: 'sha256:9f82c1e0b77c2d8f',
          taken_at: nowIso,
          os_info: { family: 'linux', name: 'Ubuntu', version: '24.04 LTS', arch: 'amd64' },
          kernel_info: { release: '6.8.0-45-generic' },
          services: [{ name: 'nginx', state: 'running', enabled: true }],
          package_count: packages.length,
          port_count: ports.length,
          service_count: 1,
          config_check_count: checks.length,
        },
        packages: filteredPkgs,
        listening_ports: ports,
        config_results: checks,
        packages_total: filteredPkgs.length,
        ports_total: ports.length,
        config_results_total: checks.length,
      });
    }
    if (path === '/api/v1/dashboard/metrics') {
      return fulfillJson(200, {
        tenant_id: tenantId,
        scope_key: 'all',
        generated_at: nowIso,
        cache_hit: false,
        open_findings_by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 },
        sla_compliance: { total_open: 0, on_track: 0, approaching: 0, overdue: 0, compliance_pct: 100 },
        mttr_by_severity: { critical_days: 0, high_days: 0, medium_days: 0, low_days: 0, overall_days: 0 },
        open_kev_findings: { count: 0, overdue_count: 0 },
        top_risky_assets: [],
        findings_by_group: [],
        coverage_by_source: { sources: [] },
        connector_health: { total: 0, healthy: 0, failing: 0, stale: 0 },
        trend_90d: { points: [] },
      });
    }
    return fulfillJson(200, { items: [], total: 0, has_more: false });
  });

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('http://localhost:3000');

  // Wait for authenticated shell and navigate to Endpoint Agents
  const agentsNav = page.getByRole('button', { name: 'Endpoint Agents' });
  await agentsNav.waitFor({ timeout: 10000 });
  await agentsNav.click();
  await page.getByRole('heading', { name: 'Endpoint Agents' }).waitFor();
  await page.getByText('prod-web-01.acme.internal').waitFor();
  await page.getByRole('button', { name: 'Refresh', exact: true }).waitFor();
  await page.screenshot({ path: '.playwright-cli/r6-desktop-agents.png' });

  // Open Enrollment Token Modal & test validation error + creation + tabs
  await page.getByRole('button', { name: 'Create Enrollment Token' }).click();
  await page.getByRole('button', { name: 'Generate Token' }).click();
  await page.getByText('Token label must be between 2 and 120 characters.').waitFor();
  await page.getByLabel('Token Label').fill('prod-k8s-nodes');
  await page.getByRole('button', { name: 'Generate Token' }).click();
  await page.getByText('kav_enr_live_verify_9911', { exact: true }).waitFor();
  await page.getByRole('tab', { name: 'macOS (launchd)' }).click();
  await page.getByRole('tab', { name: 'macOS (launchd)', selected: true }).waitFor();
  await page.waitForTimeout(200);
  await page.screenshot({ path: '.playwright-cli/r6-desktop-token-modal.png' });
  await page.getByRole('button', { name: 'Done' }).click();
  await page.getByText('prod-k8s-nodes').waitFor();

  // Revoke prod-web-01 agent
  await page.getByRole('button', { name: 'Revoke agent prod-web-01.acme.internal' }).click();
  await page.getByRole('button', { name: 'Confirm Revoke' }).click();
  await page.getByText('Revoked', { exact: true }).first().waitFor();

  // Navigate to Assets -> prod-web-01 -> Installed Software panel
  await page.getByRole('button', { name: 'Assets' }).click();
  await page.getByText('prod-web-01').first().click();
  await page.getByRole('heading', { name: 'Installed Software & Endpoint Inventory' }).waitFor();
  await page.getByText('openssl').first().waitFor();
  await page.getByLabel('Filter installed packages').fill('nginx');
  await page.getByText('1.24.0-2ubuntu7.1').waitFor();
  await page.getByLabel('Filter installed packages').fill('');
  await page.screenshot({ path: '.playwright-cli/r6-desktop-asset-inventory.png', fullPage: true });
  await page.getByRole('tab', { name: /Listening Ports/ }).click();
  await page.getByText('0.0.0.0').waitFor();
  await page.getByRole('tab', { name: /Config Checks/ }).click();
  await page.getByText('CIS-5.2.1').waitFor();

  // Mobile responsive check (390x844)
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole('button', { name: 'Open navigation' }).click();
  await page.getByRole('button', { name: 'Endpoint Agents' }).click();
  await page.getByRole('heading', { name: 'Endpoint Agents' }).waitFor();
  await page.getByRole('button', { name: 'Refresh', exact: true }).waitFor();
  await page.screenshot({ path: '.playwright-cli/r6-mobile-agents.png', fullPage: true });

  return {
    ok: true,
    consoleErrors,
    pageErrors,
    finalUrl: page.url(),
  };
}
