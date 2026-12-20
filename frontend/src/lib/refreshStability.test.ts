import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const FRONTEND_SRC = path.resolve(import.meta.dirname, '..');

function extractUseCallbackDeps(source: string, callbackName: string): string[] {
  const startIdx = source.indexOf(`const ${callbackName} = useCallback`);
  assert.ok(startIdx !== -1, `Expected to find ${callbackName} useCallback`);

  // Find the closing "}, [" of this useCallback by tracking paren/brace depth.
  const openParen = source.indexOf('(', startIdx);
  assert.ok(openParen !== -1, `Expected opening paren for ${callbackName}`);

  let depth = 0;
  let endParen = -1;
  for (let i = openParen; i < source.length; i += 1) {
    const ch = source[i];
    if (ch === '(') depth += 1;
    else if (ch === ')') {
      depth -= 1;
      if (depth === 0) {
        endParen = i;
        break;
      }
    }
  }
  assert.ok(endParen !== -1, `Expected closing paren for ${callbackName}`);

  const body = source.slice(openParen + 1, endParen);
  const depStart = body.lastIndexOf('[');
  const depEnd = body.lastIndexOf(']');
  assert.ok(depStart !== -1 && depEnd > depStart, `Expected dependency array for ${callbackName}`);

  return body
    .slice(depStart + 1, depEnd)
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean);
}

test('AgentlessSection loadAgentlessData does not depend on teams or collectors arrays', () => {
  const src = fs.readFileSync(
    path.join(FRONTEND_SRC, 'components', 'AgentlessSection.tsx'),
    'utf8',
  );
  const deps = extractUseCallbackDeps(src, 'loadAgentlessData');
  assert.ok(!deps.includes('teams'), `loadAgentlessData deps must not include teams: ${deps}`);
  assert.ok(
    !deps.includes('collectors'),
    `loadAgentlessData deps must not include collectors: ${deps}`,
  );
  assert.ok(
    !deps.includes('refreshTeams') && !deps.includes('refreshCollectors'),
    `loadAgentlessData deps must not include unref'd refresh helpers: ${deps}`,
  );
});

test('Context refresh callbacks do not depend on the state arrays they overwrite', () => {
  const checks: Array<{ file: string; callback: string; forbiddenDeps: string[] }> = [
    {
      file: 'useCollectorActions.ts',
      callback: 'refreshCollectors',
      forbiddenDeps: ['collectors'],
    },
    {
      file: 'useIamGovernanceActions.ts',
      callback: 'refreshUsers',
      forbiddenDeps: ['users'],
    },
    {
      file: 'useIamGovernanceActions.ts',
      callback: 'refreshTeams',
      forbiddenDeps: ['teams'],
    },
    {
      file: 'useIamGovernanceActions.ts',
      callback: 'refreshAuditLogs',
      forbiddenDeps: ['auditLogs'],
    },
    {
      file: 'useScanActions.ts',
      callback: 'refreshScans',
      forbiddenDeps: ['scans'],
    },
    {
      file: 'useAssetActions.ts',
      callback: 'refreshAssets',
      forbiddenDeps: ['assets'],
    },
    {
      file: 'useTenantGovernanceActions.ts',
      callback: 'refreshTenantSettings',
      forbiddenDeps: ['tenantSettings'],
    },
    {
      file: 'useTenantGovernanceActions.ts',
      callback: 'refreshDomains',
      forbiddenDeps: ['domains'],
    },
    {
      file: 'useTenantGovernanceActions.ts',
      callback: 'refreshGroups',
      forbiddenDeps: ['groups'],
    },
    {
      file: 'useReportingActions.ts',
      callback: 'refreshDashboardMetrics',
      forbiddenDeps: ['demoDashboardMetrics', 'liveDashboardMetrics'],
    },
    {
      file: 'useReportingActions.ts',
      callback: 'refreshMyReports',
      forbiddenDeps: ['reportExports', 'liveReportExports', 'demoReportExports'],
    },
  ];

  for (const check of checks) {
    const src = fs.readFileSync(path.join(FRONTEND_SRC, 'context', check.file), 'utf8');
    const deps = extractUseCallbackDeps(src, check.callback);
    for (const forbidden of check.forbiddenDeps) {
      assert.ok(
        !deps.includes(forbidden),
        `${check.file}:${check.callback} must not depend on "${forbidden}" (deps: [${deps.join(', ')}])`,
      );
    }
  }
});
