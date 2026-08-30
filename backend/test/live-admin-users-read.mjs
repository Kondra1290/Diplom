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

const result = await new Promise((resolve, reject) => {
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
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.once('end', () =>
        resolve({
          status: response.statusCode,
          body: Buffer.concat(chunks).toString('utf8'),
        }),
      );
    },
  );

  request.once('error', reject);
  request.end();
});

if (result.status !== 200) {
  throw new Error(`Administrative LDAP read returned HTTP ${result.status}`);
}

const users = JSON.parse(result.body);

if (!Array.isArray(users) || users.length === 0) {
  throw new Error('Administrative LDAP read returned an empty user list');
}

if (!users.some((user) => user?.username === username)) {
  throw new Error(`Administrative LDAP read did not return ${username}`);
}

process.stdout.write(
  `${JSON.stringify(
    {
      managementReadSucceeded: true,
      status: result.status,
      userCount: users.length,
      systemAdministratorPresent: true,
    },
    null,
    2,
  )}\n`,
);
