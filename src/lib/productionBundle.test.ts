import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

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
  { label: 'Role test accounts panel', regex: /Role test accounts/i },
  { label: 'Hardcoded demo admin password', regex: /KavachAdmin!2026/ },
  { label: 'Hardcoded demo user password', regex: /KavachUser!2026/ },
  { label: 'Dev-only demo fixture email', regex: /admin@example\.local/i },
  { label: 'Dev-only demoFixtures chunk', regex: /demoFixtures/i },
];

test('production Vite build excludes acme.sec, demo credentials, and dev-only demo fixtures', () => {
  const projectRoot = process.cwd();
  const tempOutDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-prod-build-'));

  try {
    const buildEnv: NodeJS.ProcessEnv = { ...process.env, NODE_ENV: 'production' };
    delete buildEnv.VITE_DEMO_MODE;

    const viteBin = path.join(projectRoot, 'node_modules', '.bin', 'vite');
    execFileSync(viteBin, ['build', '--outDir', tempOutDir, '--emptyOutDir'], {
      cwd: projectRoot,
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
