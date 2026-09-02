import { existsSync, readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const administrator = process.env.SYSTEM_ADMIN_TEST_USERNAME ?? 'admin1';
const certificatePath = `certs/${administrator}-cert.pem`;
const keyPath = `certs/${administrator}-key.pem`;
const caPath = process.env.HTTPS_CA_PATH;

for (const path of [certificatePath, keyPath, caPath]) {
  if (!path || !existsSync(path)) {
    throw new Error(`Required certificate file is missing: ${path ?? '<empty>'}`);
  }
}

function request(path, method = 'GET', body) {
  return new Promise((resolve, reject) => {
    const requestBody = body === undefined ? undefined : JSON.stringify(body);
    const outgoing = https.request(
      {
        hostname: 'localhost',
        port: Number(process.env.PORT ?? 3000),
        path,
        method,
        ca: readFileSync(caPath),
        cert: readFileSync(certificatePath),
        key: readFileSync(keyPath),
        rejectUnauthorized: true,
        headers:
          requestBody === undefined
            ? { accept: 'application/json', 'cache-control': 'no-store' }
            : {
                accept: 'application/json',
                'cache-control': 'no-store',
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
    outgoing.once('error', reject);
    outgoing.end(requestBody);
  });
}

const usersResponse = await request('/admin/users');
if (usersResponse.status !== 200 || !Array.isArray(usersResponse.data)) {
  throw new Error(`User catalog request failed with HTTP ${usersResponse.status}`);
}

const desiredAccess = new Map([
  ['ivanov', 'read_only'],
  ['petrov', 'read_write'],
]);
const updated = [];

for (const [username, accessLevel] of desiredAccess) {
  const user = usersResponse.data.find((item) => item.username === username);
  if (!user) throw new Error(`LDAP user is missing: ${username}`);

  const current = Array.isArray(user.resourceAccesses)
    ? user.resourceAccesses
    : [];
  const resourceAccesses = current.filter(
    (assignment) => assignment.resourceCode !== 'postgres-demo',
  );
  resourceAccesses.push({
    resourceCode: 'postgres-demo',
    accessLevel,
    ...(current.find(
      (assignment) => assignment.resourceCode === 'postgres-demo',
    )?.accessPolicy
      ? {
          accessPolicy: current.find(
            (assignment) => assignment.resourceCode === 'postgres-demo',
          ).accessPolicy,
        }
      : {}),
  });

  const update = await request(
    `/admin/users/${encodeURIComponent(username)}/access`,
    'PATCH',
    { resourceAccesses },
  );
  if (update.status !== 200) {
    throw new Error(
      `Access restoration failed for ${username} with HTTP ${update.status}: ${String(update.data?.message ?? 'unknown error')}`,
    );
  }
  const restored = update.data?.resourceAccesses?.find(
    (assignment) => assignment.resourceCode === 'postgres-demo',
  );
  if (restored?.accessLevel !== accessLevel) {
    throw new Error(`Unexpected PostgreSQL access returned for ${username}`);
  }
  updated.push({ username, accessLevel });
}

process.stdout.write(
  `${JSON.stringify({ updated, otherAssignmentsPreserved: true }, null, 2)}\n`,
);
