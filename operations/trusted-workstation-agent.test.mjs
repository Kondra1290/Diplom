import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const agentSource = readFileSync(
  new URL('./trusted-workstation-agent.ps1', import.meta.url),
  'utf8',
);

test('adds HSTS to every local agent HTTP response', () => {
  const responseWriter = agentSource.match(
    /function Write-HttpResponse\b[\s\S]*?(?=\r?\nfunction\s)/,
  );

  assert.ok(responseWriter, 'Write-HttpResponse function was not found');
  assert.match(
    responseWriter[0],
    /'Strict-Transport-Security'\s*=\s*'max-age=31536000'/,
  );
});
