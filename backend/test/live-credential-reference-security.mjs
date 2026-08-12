import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const ca = readFileSync(process.env.HTTPS_CA_PATH);
const admin = {
  cert: readFileSync('certs/admin1-cert.pem'),
  key: readFileSync('certs/admin1-key.pem'),
};

function request(path) {
  return new Promise((resolve, reject) => {
    const req = https.get(
      {
        hostname: 'localhost',
        port: Number(process.env.PORT ?? 3000),
        path,
        ca,
        ...admin,
        rejectUnauthorized: true,
      },
      (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => {
          resolve({
            status: response.statusCode,
            raw: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.once('error', reject);
  });
}

const [resources, references] = await Promise.all([
  request('/admin/resources'),
  request('/admin/resources/credential-references'),
]);

if (resources.status !== 200 || references.status !== 200) {
  throw new Error('Administrative credential-reference endpoints failed');
}

for (const response of [resources, references]) {
  if (/vaultMount|vaultPath|vault_mount|vault_path|secret\//i.test(response.raw)) {
    throw new Error('Administrative API exposed a Vault location');
  }
}

const resourceItems = JSON.parse(resources.raw);
const referenceItems = JSON.parse(references.raw);

if (
  resourceItems.length === 0 ||
  referenceItems.length === 0 ||
  resourceItems.some(
    (resource) =>
      !resource.credentialReference?.id ||
      !resource.credentialReference?.label,
  )
) {
  throw new Error('Opaque credential references are incomplete');
}

process.stdout.write(
  `${JSON.stringify(
    {
      resources: resourceItems.length,
      selectableCredentials: referenceItems.length,
      vaultLocationsExposed: false,
    },
    null,
    2,
  )}\n`,
);
