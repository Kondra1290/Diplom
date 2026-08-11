import { existsSync, readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const [resourceCode, requestedState] = process.argv.slice(2);
const administrator = process.env.SYSTEM_ADMIN_TEST_USERNAME ?? 'admin1';
const administratorCertificate = `certs/${administrator}-cert.pem`;
const administratorKey = `certs/${administrator}-key.pem`;

if (!resourceCode || !/^[a-z0-9][a-z0-9._-]{1,127}$/.test(resourceCode)) {
  throw new Error(
    'Usage: node scripts/set-resource-active.mjs <resource-code> <true|false>',
  );
}

if (!['true', 'false'].includes(requestedState)) {
  throw new Error('Resource state must be true or false');
}

if (!existsSync(administratorCertificate) || !existsSync(administratorKey)) {
  throw new Error(
    `System administrator certificate is missing for ${administrator}`,
  );
}

const requestBody = JSON.stringify({ active: requestedState === 'true' });
const response = await new Promise((resolve, reject) => {
  const request = https.request(
    {
      hostname: 'localhost',
      port: Number(process.env.PORT ?? 3000),
      path: `/admin/resources/${encodeURIComponent(resourceCode)}`,
      method: 'PATCH',
      ca: readFileSync(process.env.HTTPS_CA_PATH),
      cert: readFileSync(administratorCertificate),
      key: readFileSync(administratorKey),
      rejectUnauthorized: true,
      headers: {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(requestBody),
      },
    },
    (incoming) => {
      const chunks = [];

      incoming.on('data', (chunk) => chunks.push(chunk));
      incoming.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve({
          status: incoming.statusCode,
          data: raw ? JSON.parse(raw) : null,
        });
      });
    },
  );

  request.on('error', reject);
  request.end(requestBody);
});

if (response.status !== 200) {
  throw new Error(
    `Backend returned HTTP ${response.status}: ${JSON.stringify(response.data)}`,
  );
}

if (response.data?.active !== (requestedState === 'true')) {
  throw new Error('Backend returned an unexpected resource state');
}

console.log(
  JSON.stringify(
    {
      resource: response.data.code,
      active: response.data.active,
      connectorType: response.data.connectorType,
      targetUrl: response.data.targetUrl,
    },
    null,
    2,
  ),
);
