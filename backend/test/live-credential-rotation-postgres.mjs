import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const response = await new Promise((resolve, reject) => {
  const request = https.request(
    {
      hostname: 'localhost',
      port: Number(process.env.PORT ?? 3000),
      path: '/admin/resources/postgres-demo/rotate',
      method: 'POST',
      ca: readFileSync(process.env.HTTPS_CA_PATH),
      cert: readFileSync('certs/admin1-cert.pem'),
      key: readFileSync('certs/admin1-key.pem'),
      rejectUnauthorized: true,
      headers: { 'Content-Type': 'application/json', 'Content-Length': '2' },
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
  request.end('{}');
});

if (response.status !== 201) {
  throw new Error(
    `PostgreSQL credential rotation returned HTTP ${response.status}: ${response.raw}`,
  );
}

if (/password|vaultPath|vaultMount|secret\//i.test(response.raw)) {
  throw new Error('Credential rotation response exposed protected data');
}

const result = JSON.parse(response.raw);
if (result.status !== 'SUCCEEDED') {
  throw new Error(`Unexpected rotation status: ${result.status}`);
}

process.stdout.write(
  `${JSON.stringify(
    {
      resource: result.resourceCode,
      status: result.status,
      secretExposed: false,
    },
    null,
    2,
  )}\n`,
);
