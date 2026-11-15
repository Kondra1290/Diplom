import assert from 'node:assert/strict';
import test from 'node:test';

import { sanitizeZapReport } from './sanitize-zap-report.mjs';

test('redacts ZAP request and response credentials', () => {
  const source = [
    'Cookie: session=secret-cookie<br />',
    'Set-Cookie: session=secret-set-cookie; Secure<br />',
    'Authorization: Bearer secret-bearer<br />',
    'GET https://example.test/?token=secret-url HTTP/1.1<br />',
    'Sec-WebSocket-Key: secret-websocket-key<br />',
    'name=&quot;sessionToken&quot; value=&quot;secret-form&quot;',
    '{&quot;presenceToken&quot;:&quot;secret-json&quot;}',
    'GET https://example.test/?csrfToken=secret-csrf-url HTTP/1.1<br />',
    'name=&quot;csrfToken&quot; value=&quot;secret-csrf-form&quot;',
    'csrfToken=secret-csrf-body&amp;thumbprint=public-thumbprint',
    'const wsToken = &quot;secret-vite-token&quot;;',
  ].join('\n');

  const sanitized = sanitizeZapReport(source);

  for (const secret of [
    'secret-cookie',
    'secret-set-cookie',
    'secret-bearer',
    'secret-url',
    'secret-websocket-key',
    'secret-form',
    'secret-json',
    'secret-csrf-url',
    'secret-csrf-form',
    'secret-csrf-body',
    'secret-vite-token',
  ]) {
    assert.equal(sanitized.includes(secret), false, `${secret} was not redacted`);
  }
  assert.match(sanitized, /Cookie: \[REDACTED\]/);
  assert.match(sanitized, /token=\[REDACTED\]/);
});
