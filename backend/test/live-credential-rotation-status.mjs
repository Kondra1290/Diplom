import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const response = await new Promise((resolve, reject) => {
  const request = https.get(
    {
      hostname: 'localhost',
      port: Number(process.env.PORT ?? 3000),
      path: '/admin/resources/rotations',
      ca: readFileSync(process.env.HTTPS_CA_PATH),
      cert: readFileSync('certs/admin1-cert.pem'),
      key: readFileSync('certs/admin1-key.pem'),
      rejectUnauthorized: true,
    },
    (result) => {
      const chunks = [];
      result.on('data', (chunk) => chunks.push(chunk));
      result.on('end', () =>
        resolve({
          status: result.statusCode,
          raw: Buffer.concat(chunks).toString('utf8'),
        }),
      );
    },
  );
  request.once('error', reject);
});

if (response.status !== 200) {
  throw new Error(`Rotation status endpoint returned HTTP ${response.status}`);
}

if (/vaultPath|vaultMount|password|secret\//i.test(response.raw)) {
  throw new Error('Rotation status endpoint exposed secret metadata');
}

const rotations = JSON.parse(response.raw);
const supported = rotations.filter((item) => item.supported);

if (rotations.length === 0 || supported.length < 4) {
  throw new Error('Expected rotation-capable resources are missing');
}

if (supported.some((item) => !item.configured)) {
  throw new Error('Vault rotation AppRole is not active in backend');
}

process.stdout.write(
  `${JSON.stringify(
    {
      resources: rotations.length,
      rotationCapable: supported.map((item) => item.resourceCode),
      appRoleConfigured: true,
      secretMetadataExposed: false,
    },
    null,
    2,
  )}\n`,
);
