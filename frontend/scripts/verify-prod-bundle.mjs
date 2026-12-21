import fs from 'node:fs';
import path from 'node:path';

const targetArg = process.argv[2];
const distDir = path.resolve(process.cwd(), targetArg || 'dist');

if (!fs.existsSync(distDir)) {
  console.error(`Production build directory not found: ${distDir}. Run "npm run build" first.`);
  process.exit(1);
}

const forbidden = [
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

function walk(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walk(full));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  return results;
}

const files = walk(distDir);
if (!files.some((f) => f.endsWith('.js'))) {
  console.error('No compiled JavaScript bundles found in dist/.');
  process.exit(1);
}

const violations = [];
for (const file of files) {
  const rel = path.relative(distDir, file);
  const content = fs.readFileSync(file, 'utf8');
  for (const { label, regex } of forbidden) {
    if (regex.test(rel) || regex.test(content)) {
      violations.push(`${rel}: matched forbidden ${label}`);
    }
  }
}

if (violations.length > 0) {
  console.error('Production bundle audit FAILED:\n' + violations.join('\n'));
  process.exit(1);
}

console.log(`Production bundle audit passed (${files.length} files scanned, 0 forbidden strings).`);
