import {
  createResult,
  createSecurityClient,
  finishResult,
  responseSummary,
} from './security-test-common.mjs';

const result = createResult('tls-security-headers');
const client = await createSecurityClient('petrov');

try {
  const response = await client.request('/ldap/me');
  result.record('identity-response', responseSummary(response));
  result.record('security-headers', response.headers);

  const header = (name) => String(response.headers[name] ?? '');

  result.check(
    'valid client certificate completes TLS and reaches the backend',
    response.status === 200 && response.body?.username === 'petrov',
    { actualStatus: response.status, actualUsername: response.body?.username },
  );
  result.check(
    'HSTS is enabled',
    /(?:^|;)\s*max-age=\d+/i.test(header('strict-transport-security')),
    { actual: header('strict-transport-security') },
  );
  result.check(
    'content type sniffing is disabled',
    header('x-content-type-options').toLowerCase() === 'nosniff',
    { actual: header('x-content-type-options') },
  );
  result.check(
    'framing is denied',
    header('x-frame-options').toUpperCase() === 'DENY',
    { actual: header('x-frame-options') },
  );
  result.check(
    'referrer information is disabled',
    header('referrer-policy').toLowerCase() === 'no-referrer',
    { actual: header('referrer-policy') },
  );
  result.check(
    'sensitive response caching is disabled',
    header('cache-control').toLowerCase().includes('no-store'),
    { actual: header('cache-control') },
  );
  result.check(
    'CSP denies content by default',
    header('content-security-policy').includes("default-src 'none'"),
    { actual: header('content-security-policy') },
  );
  result.check(
    'CSP denies framing',
    header('content-security-policy').includes("frame-ancestors 'none'"),
    { actual: header('content-security-policy') },
  );
  result.check(
    'permissions policy is present',
    header('permissions-policy').length > 0,
    { actual: header('permissions-policy') },
  );
} catch (error) {
  result.check('TLS request can be completed', false, {
    error: String(error?.message ?? error),
  });
}

await finishResult(result);
