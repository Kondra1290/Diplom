import { existsSync, readFileSync } from 'node:fs';
import https from 'node:https';

process.loadEnvFile('.env');

const port = Number(process.env.PORT ?? 3000);
const username = process.env.SYSTEM_ADMIN_TEST_USERNAME ?? 'admin1';
const certificatePath = `certs/${username}-cert.pem`;
const keyPath = `certs/${username}-key.pem`;
const caPath = process.env.HTTPS_CA_PATH;

for (const path of [certificatePath, keyPath, caPath]) {
  if (!path || !existsSync(path)) {
    throw new Error(`Required certificate file is missing: ${path ?? '<empty>'}`);
  }
}

const status = await new Promise((resolve, reject) => {
  const request = https.request(
    {
      hostname: 'localhost',
      port,
      path: '/admin/users',
      method: 'GET',
      ca: readFileSync(caPath),
      cert: readFileSync(certificatePath),
      key: readFileSync(keyPath),
      rejectUnauthorized: true,
      headers: {
        accept: 'application/json',
        'cache-control': 'no-store',
      },
    },
    (response) => {
      response.resume();
      response.once('end', () => resolve(response.statusCode));
    },
  );

  request.once('error', reject);
  request.end();
});

if (status !== 200) {
  throw new Error(`Administrative LDAP read returned HTTP ${status}`);
}

process.stdout.write(
  `${JSON.stringify({ managementReadSucceeded: true, status }, null, 2)}\n`,
);
