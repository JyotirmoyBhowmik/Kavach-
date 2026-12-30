import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'vitest';

function collectFilesRecursive(dirPath: string): string[] {
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectFilesRecursive(fullPath));
    } else if (entry.isFile()) {
      files.push(fullPath);
    }
  }
  return files;
}

const FORBIDDEN_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'acme.sec domain', regex: /acme\.sec/i },
  { label: 'demoFixtures module reference', regex: /demo[-_]?fixtures/i },
  { label: 'fixtures module path or symbol', regex: /\bfixtures\b/i },
  { label: 'Role test accounts panel', regex: /Role test accounts/i },
  { label: 'Hardcoded demo admin password', regex: /KavachAdmin!2026/ },
  { label: 'Hardcoded demo user password', regex: /KavachUser!2026/ },
  { label: 'Hardcoded E2E credential', regex: /KavachE2E!/ },
  { label: 'Dev-only demo fixture email', regex: /example\.local/i },
  { label: 'Dev-only DEMO_TOTP_CODE symbol', regex: /DEMO_TOTP_CODE/ },
  { label: 'Dev-only DEMO_RECOVERY_CODES symbol', regex: /DEMO_RECOVERY_CODES/ },
  { label: 'Demo preview simulator UI', regex: /Demo preview simulator/i },
  { label: 'Fake connector UI label', regex: /Fake Connector/i },
  { label: 'Fake connector type literal', regex: /type:\s*['"]fake['"]|fake_connector/i },
  { label: 'Dev-only connectorFixtures module', regex: /connector[-_]?fixtures/i },
];

test('production Vite build excludes acme.sec, demoFixtures, and any fixtures module', () => {
  const frontendRoot = path.resolve(import.meta.dirname, '..');
  const tempOutDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-frontend-prod-build-'));

  try {
    const buildEnv: NodeJS.ProcessEnv = { ...process.env, NODE_ENV: 'production' };
    delete buildEnv.VITE_DEMO_MODE;

    const viteEntry = path.join(frontendRoot, 'node_modules', 'vite', 'bin', 'vite.js');

    execFileSync(process.execPath, [viteEntry, 'build', '--outDir', tempOutDir, '--emptyOutDir'], {
      cwd: frontendRoot,
      env: buildEnv,
      stdio: 'pipe',
    });

    const builtFiles = collectFilesRecursive(tempOutDir);
    assert.ok(builtFiles.length > 0, 'Expected production build output files.');
    assert.ok(
      builtFiles.some((filePath) => filePath.endsWith('.js')),
      'Expected at least one compiled JavaScript bundle in production output.',
    );

    const violations: string[] = [];
    for (const filePath of builtFiles) {
      const relativePath = path.relative(tempOutDir, filePath);
      const content = fs.readFileSync(filePath, 'utf8');
      for (const { label, regex } of FORBIDDEN_PATTERNS) {
        if (regex.test(relativePath) || regex.test(content)) {
          violations.push(`${relativePath}: matched forbidden ${label}`);
        }
      }
    }

    assert.deepEqual(
      violations,
      [],
      `Production bundle leaked forbidden strings:\n${violations.join('\n')}`,
    );
  } finally {
    fs.rmSync(tempOutDir, { recursive: true, force: true });
  }
});
