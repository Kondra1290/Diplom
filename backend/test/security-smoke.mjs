import { spawnSync } from 'node:child_process';
import process from 'node:process';

const scenarios = [
  ['required services preflight', './test/preflight.mjs'],
  ['mTLS requires a client certificate', './test/live-mtls.mjs'],
  ['untrusted browser origin is rejected', './test/live-browser-origin.mjs'],
  ['defensive response headers are present', './test/response-headers.mjs'],
  ['unknown LDAP identity is rejected', './test/live-unknown-user.mjs'],
  ['administrator allow flow', './test/live-smoke.mjs'],
  ['ordinary user allow and deny flow', './test/live-deny.mjs'],
  ['brokered session isolation', './test/live-session-security.mjs'],
  [
    'administrative client certificate lifecycle',
    './test/live-admin-certificates.mjs',
  ],
  ['administrative LDAP user lifecycle', './test/live-admin-users.mjs'],
];
const results = [];

for (const [name, script] of scenarios) {
  process.stdout.write(`\n=== ${name} ===\n`);

  const result = spawnSync(process.execPath, [script], {
    cwd: process.cwd(),
    encoding: 'utf8',
    stdio: 'inherit',
  });
  const passed = result.status === 0;

  results.push({ name, passed });

  if (!passed) {
    console.error(
      JSON.stringify(
        {
          status: 'failed',
          failedScenario: name,
          completedScenarios: results,
        },
        null,
        2,
      ),
    );
    process.exit(result.status ?? 1);
  }
}

console.log(
  JSON.stringify(
    {
      status: 'passed',
      scenarios: results,
    },
    null,
    2,
  ),
);
