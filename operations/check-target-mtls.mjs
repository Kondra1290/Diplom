import { readFileSync } from 'node:fs';
import https from 'node:https';
import { isAbsolute, resolve } from 'node:path';
import process from 'node:process';

const projectRoot = resolve(import.meta.dirname, '..');
const backendRoot = resolve(projectRoot, 'backend');
process.loadEnvFile(resolve(backendRoot, '.env'));

const target = process.argv[2];

if (!target) {
  throw new Error('An HTTPS target URL is required.');
}

const url = new URL(target);

if (url.protocol !== 'https:') {
  throw new Error('The target health check requires HTTPS.');
}

function configuredPath(name) {
  const value = process.env[name];

  if (!value) {
    throw new Error(`Missing ${name}.`);
  }

  return isAbsolute(value) ? value : resolve(backendRoot, value);
}

try {
  await new Promise((resolveRequest, rejectRequest) => {
    const request = https.get(
      url,
      {
        ca: readFileSync(configuredPath('ACCESS_TARGET_CA_PATH')),
        cert: readFileSync(configuredPath('ACCESS_TARGET_CLIENT_CERT_PATH')),
        key: readFileSync(configuredPath('ACCESS_TARGET_CLIENT_KEY_PATH')),
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
        timeout: 5000,
      },
      (response) => {
        response.resume();

        if (response.statusCode >= 200 && response.statusCode < 300) {
          resolveRequest();
          return;
        }

        rejectRequest(
          new Error(`Target returned HTTP ${response.statusCode ?? 'unknown'}.`),
        );
      },
    );

    request.once('timeout', () =>
      request.destroy(new Error('Request timed out.')),
    );
    request.once('error', rejectRequest);
  });
} catch (error) {
  process.stderr.write(
    `${error instanceof Error ? error.message : 'Target health check failed.'}\n`,
  );
  process.exitCode = 1;
}
