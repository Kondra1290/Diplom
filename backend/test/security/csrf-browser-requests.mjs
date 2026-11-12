import { randomUUID } from 'node:crypto';

import {
  cookieFromResponse,
  createResult,
  createSecurityClient,
  finishResult,
  responseSummary,
} from './security-test-common.mjs';

const result = createResult('csrf-browser-requests');
const user = await createSecurityClient('testuser1');
const tokenResponse = await user.request('/csrf-token');
const csrfToken = tokenResponse.body?.csrfToken;
const csrfCookie = cookieFromResponse(tokenResponse, '__Host-pam_csrf');
result.record('csrf-token-response', {
  status: tokenResponse.status,
  hasBodyToken: typeof csrfToken === 'string',
  hasCookieToken: typeof csrfCookie === 'string',
});
result.check(
  'server issues matching CSRF cookie and response token',
  tokenResponse.status === 200 &&
    typeof csrfToken === 'string' &&
    csrfToken === csrfCookie,
);

const path = `/access/sessions/${randomUUID()}`;
const browserHeaders = {
  origin: 'https://diplom.demo.test:5173',
  'sec-fetch-site': 'same-site',
  'user-agent': 'Mozilla/5.0 security-test',
  cookie: `__Host-pam_csrf=${csrfCookie ?? ''}`,
};

const missing = await user.request(path, {
  method: 'DELETE',
  headers: browserHeaders,
});
result.record('missing-token', responseSummary(missing));
result.check(
  'browser mutation without CSRF header is rejected',
  missing.status === 403 && missing.body?.code === 'CSRF_TOKEN_INVALID',
  { actualStatus: missing.status, actualCode: missing.body?.code },
);

const mismatched = await user.request(path, {
  method: 'DELETE',
  headers: {
    ...browserHeaders,
    'x-csrf-token': 'A'.repeat(43),
  },
});
result.record('mismatched-token', responseSummary(mismatched));
result.check(
  'mismatched CSRF cookie/header pair is rejected',
  mismatched.status === 403 && mismatched.body?.code === 'CSRF_TOKEN_INVALID',
  { actualStatus: mismatched.status, actualCode: mismatched.body?.code },
);

const forgedOrigin = await user.request(path, {
  method: 'DELETE',
  headers: {
    ...browserHeaders,
    origin: 'https://evil.invalid',
    'x-csrf-token': csrfToken ?? '',
  },
});
result.record('forged-origin', responseSummary(forgedOrigin));
result.check('forged browser Origin is rejected', forgedOrigin.status === 403, {
  actualStatus: forgedOrigin.status,
});

const noOrigin = await user.request(path, {
  method: 'DELETE',
  headers: {
    'sec-fetch-site': 'same-origin',
    'user-agent': 'Mozilla/5.0 security-test',
    cookie: `__Host-pam_csrf=${csrfCookie ?? ''}`,
  },
});
result.record('browser-without-origin-and-token', responseSummary(noOrigin));
result.check(
  'browser-classified mutation without Origin still requires a CSRF token',
  noOrigin.status === 403 && noOrigin.body?.code === 'CSRF_TOKEN_INVALID',
  { actualStatus: noOrigin.status, actualCode: noOrigin.body?.code },
);

const valid = await user.request(path, {
  method: 'DELETE',
  headers: {
    ...browserHeaders,
    'x-csrf-token': csrfToken ?? '',
  },
});
result.record('valid-token', responseSummary(valid));
result.check(
  'matching token passes CSRF middleware and reaches object authorization',
  valid.status === 404,
  { actualStatus: valid.status },
);

await finishResult(result);
