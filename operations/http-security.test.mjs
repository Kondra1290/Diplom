import assert from 'node:assert/strict';
import test from 'node:test';

import { stripSensitiveQueryParameters } from './http-security.mjs';

test('removes sensitive query parameters and preserves ordinary parameters', () => {
  assert.equal(
    stripSensitiveQueryParameters(
      '/?token=secret&view=devices&csrfToken=csrf-secret',
      'https://localhost:5173',
    ),
    '/?view=devices',
  );
});

test('does not redirect an ordinary query string', () => {
  assert.equal(
    stripSensitiveQueryParameters(
      '/?view=devices',
      'https://localhost:5173',
    ),
    undefined,
  );
});
