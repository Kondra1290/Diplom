import { readFileSync } from 'node:fs';
import https from 'node:https';
import { dirname, isAbsolute, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const operationsDirectory = dirname(fileURLToPath(import.meta.url));
const projectRoot = resolve(operationsDirectory, '..');
const backendRoot = resolve(projectRoot, 'backend');

process.loadEnvFile(resolve(backendRoot, '.env'));

function resolveBackendPath(value, name) {
  if (!value) {
    throw new Error(`${name} is missing`);
  }

  return isAbsolute(value) ? value : resolve(backendRoot, value);
}

const opaUrl = new URL('/v1/data/policy_config/grafana', process.env.OPA_URL);

if (opaUrl.protocol !== 'https:') {
  throw new Error('OPA_URL must use https://');
}

const body = await new Promise((resolveRequest, rejectRequest) => {
  const request = https.get(
    opaUrl,
    {
      ca: readFileSync(resolveBackendPath(process.env.OPA_CA_PATH, 'OPA_CA_PATH')),
      cert: readFileSync(
        resolveBackendPath(
          process.env.OPA_CLIENT_CERT_PATH,
          'OPA_CLIENT_CERT_PATH',
        ),
      ),
      key: readFileSync(
        resolveBackendPath(
          process.env.OPA_CLIENT_KEY_PATH,
          'OPA_CLIENT_KEY_PATH',
        ),
      ),
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
      timeout: 5000,
    },
    (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => {
        if (!response.statusCode || response.statusCode >= 300) {
          rejectRequest(
            new Error(`OPA returned HTTP ${response.statusCode ?? 'unknown'}`),
          );
          return;
        }

        resolveRequest(Buffer.concat(chunks).toString('utf8'));
      });
    },
  );

  request.once('timeout', () => request.destroy(new Error('OPA request timed out')));
  request.once('error', rejectRequest);
});

const response = JSON.parse(body);

if (!response.result) {
  throw new Error('OPA did not load the Grafana policy configuration');
}

process.stdout.write(JSON.stringify(response));
