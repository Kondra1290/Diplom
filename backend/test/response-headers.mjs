import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const username = process.argv[2] ?? 'petrov';
const port = Number(process.env.PORT ?? 3000);

function requestIdentity() {
  return new Promise((resolve, reject) => {
    const request = https.get(
      {
        hostname: 'localhost',
        port,
        path: '/ldap/me',
        ca: readFileSync(process.env.HTTPS_CA_PATH),
        cert: readFileSync(`certs/${username}-cert.pem`),
        key: readFileSync(`certs/${username}-key.pem`),
        rejectUnauthorized: true,
      },
      (response) => {
        let raw = '';

        response.setEncoding('utf8');
        response.on('data', (chunk) => {
          raw += chunk;
        });
        response.on('end', () => {
          resolve({
            status: response.statusCode,
            headers: response.headers,
            data: raw ? JSON.parse(raw) : null,
          });
        });
      },
    );

    request.once('error', reject);
  });
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const response = await requestIdentity();

assert(response.status === 200, `GET /ldap/me returned ${response.status}`);
assert(
  response.headers['cache-control']?.includes('no-store'),
  'Cache-Control does not contain no-store',
);
assert(
  response.headers['x-content-type-options'] === 'nosniff',
  'X-Content-Type-Options is not nosniff',
);
assert(
  response.headers['x-frame-options'] === 'DENY',
  'X-Frame-Options is not DENY',
);
assert(
  response.headers['content-security-policy']?.includes(
    "default-src 'none'",
  ),
  'Content-Security-Policy does not deny content by default',
);
assert(
  response.headers['strict-transport-security'] === 'max-age=31536000',
  'Strict-Transport-Security is missing or invalid',
);
assert(
  response.headers['x-powered-by'] === undefined,
  'X-Powered-By exposes the backend framework',
);

console.log(
  JSON.stringify(
    {
      status: response.status,
      username: response.data.username,
      headers: {
        cacheControl: response.headers['cache-control'],
        contentTypeOptions: response.headers['x-content-type-options'],
        frameOptions: response.headers['x-frame-options'],
        contentSecurityPolicy: response.headers['content-security-policy'],
        strictTransportSecurity:
          response.headers['strict-transport-security'],
        referrerPolicy: response.headers['referrer-policy'],
        permissionsPolicy: response.headers['permissions-policy'],
      },
    },
    null,
    2,
  ),
);
