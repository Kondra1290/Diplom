import { existsSync, readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const administrator = process.env.SYSTEM_ADMIN_TEST_USERNAME ?? 'admin1';
const certificatePath = `certs/${administrator}-cert.pem`;
const keyPath = `certs/${administrator}-key.pem`;
const caPath = process.env.HTTPS_CA_PATH;
const includePrivileged = process.argv.includes('--include-privileged');
const resourceCodes = includePrivileged
  ? ['postgres-demo', 'postgres-superuser-test']
  : ['postgres-demo'];
const resourceHost = requireSetting('POSTGRES_RESOURCE_HOST');
const resourcePort = Number(requireSetting('POSTGRES_RESOURCE_PORT'));
if (
  !Number.isInteger(resourcePort) ||
  resourcePort < 1 ||
  resourcePort > 65535
) {
  throw new Error('POSTGRES_RESOURCE_PORT must be a valid TCP port');
}
const expectedTarget = `postgresql://${resourceHost}:${resourcePort}/protected_resource_demo`;

for (const path of [certificatePath, keyPath, caPath]) {
  if (!path || !existsSync(path)) {
    throw new Error(
      `Required certificate file is missing: ${path ?? '<empty>'}`,
    );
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
          let data = raw;
          try {
            data = raw ? JSON.parse(raw) : null;
          } catch {
            // Preserve a non-JSON error body without printing credentials.
          }
          resolve({ status: incoming.statusCode, data });
        });
      },
    );
    outgoing.once('error', reject);
    outgoing.end(requestBody);
  });
}

const catalogResponse = await request('/admin/resources');
if (catalogResponse.status !== 200 || !Array.isArray(catalogResponse.data)) {
  throw new Error(
    `Resource catalog request failed with HTTP ${catalogResponse.status}`,
  );
}

const resources = resourceCodes.map((code) => {
  const resource = catalogResponse.data.find((item) => item.code === code);
  if (!resource) throw new Error(`Required resource is missing: ${code}`);
  if (resource.connectorType !== 'postgres_broker') {
    throw new Error(`Unexpected connector for ${code}`);
  }
  if (resource.targetUrl !== expectedTarget) {
    throw new Error(`Unexpected remote PostgreSQL target for ${code}`);
  }
  return resource;
});

const referenceIds = [
  ...new Set(resources.map((resource) => resource.credentialReference.id)),
];

for (const referenceId of referenceIds) {
  const verification = await request(
    `/admin/resources/credential-references/${encodeURIComponent(referenceId)}/verify`,
    'POST',
  );
  if (verification.status !== 201 && verification.status !== 200) {
    throw new Error(
      `Managed account verification failed with HTTP ${verification.status}`,
    );
  }
  if (verification.data?.verificationStatus !== 'OK') {
    throw new Error('Managed account verification returned a non-OK status');
  }
}

const activated = [];
for (const resource of resources) {
  const activation = await request(
    `/admin/resources/${encodeURIComponent(resource.code)}`,
    'PATCH',
    { active: true },
  );
  if (activation.status !== 200 || activation.data?.active !== true) {
    throw new Error(
      `Resource activation failed for ${resource.code} with HTTP ${activation.status}`,
    );
  }
  activated.push(resource.code);
}

process.stdout.write(
  `${JSON.stringify(
    {
      target: `${resourceHost}:${resourcePort}/protected_resource_demo`,
      tlsMode: process.env.POSTGRES_RESOURCE_SSL_MODE,
      managedAccountsVerified: referenceIds.length,
      activated,
      secretValuesExposed: false,
    },
    null,
    2,
  )}\n`,
);

function requireSetting(name) {
  const value = process.env[name]?.trim();
  if (!value)
    throw new Error(`Required environment setting is missing: ${name}`);
  return value;
}
