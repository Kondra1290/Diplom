import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

async function rotate(resourceCode) {
  const response = await new Promise((resolve, reject) => {
    const request = https.request(
      {
        hostname: 'localhost',
        port: Number(process.env.PORT ?? 3000),
        path: `/admin/resources/${encodeURIComponent(resourceCode)}/rotate`,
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
      `${resourceCode} credential rotation returned HTTP ${response.status}: ${response.raw}`,
    );
  }

  if (/password|vaultPath|vaultMount|secret\//i.test(response.raw)) {
    throw new Error(`${resourceCode} rotation response exposed protected data`);
  }

  const result = JSON.parse(response.raw);
  if (result.status !== 'SUCCEEDED') {
    throw new Error(`${resourceCode} returned status ${result.status}`);
  }

  return {
    resource: result.resourceCode,
    status: result.status,
    secretExposed: false,
  };
}

const results = [];
for (const resourceCode of ['test-app', 'admin-panel']) {
  results.push(await rotate(resourceCode));
}

process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
