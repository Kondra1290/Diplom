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

function getJson(path) {
  return new Promise((resolve, reject) => {
  const request = https.request(
    {
      hostname: 'localhost',
      port,
      path,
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
      response.once('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        if (response.statusCode !== 200) {
          reject(new Error(`${path} returned HTTP ${response.statusCode}`));
          return;
        }
        resolve(JSON.parse(body));
      });
    },
  );

  request.once('error', reject);
  request.end();
  });
}

const [users, resources] = await Promise.all([
  getJson('/admin/users'),
  getJson('/admin/resources'),
]);

if (!Array.isArray(users) || users.length === 0) {
  throw new Error('Administrative LDAP read returned no users');
}

if (!Array.isArray(resources) || resources.every((resource) => !resource.active)) {
  throw new Error('Administrative catalog returned no active resources');
}

process.stdout.write(
  `${JSON.stringify(
    {
      managementReadSucceeded: true,
      users: users.map((user) => user.username),
      activeResources: resources
        .filter((resource) => resource.active)
        .map((resource) => ({
          code: resource.code,
          assignableAccounts: resource.credentialReferences.length,
          accountLabels: resource.credentialReferences.map(
            (reference) => reference.label,
          ),
        })),
      secretValuesPrinted: false,
    },
    null,
    2,
  )}\n`,
);
