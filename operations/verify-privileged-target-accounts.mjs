import { readFileSync } from 'node:fs';
import https from 'node:https';
import { isAbsolute, resolve } from 'node:path';
import process from 'node:process';

const projectRoot = resolve(import.meta.dirname, '..');
const backendRoot = resolve(projectRoot, 'backend');
process.loadEnvFile(resolve(backendRoot, '.env'));

function readOption(name) {
  const index = process.argv.indexOf(name);
  if (index < 0 || !process.argv[index + 1]) {
    throw new Error(`Missing required option ${name}`);
  }
  return process.argv[index + 1];
}

function configuredPath(name) {
  const value = process.env[name];
  if (!value) throw new Error(`Missing ${name}`);
  return isAbsolute(value) ? value : resolve(backendRoot, value);
}

function normalizedTarget(value) {
  const target = new URL(value);
  if (target.protocol !== 'https:' || target.username || target.password) {
    throw new Error('Grafana verification requires a credential-free HTTPS URL');
  }
  const authority = `${target.hostname.toLowerCase()}:${target.port || '443'}`;
  const allowlist = new Set(
    (process.env.ACCESS_TARGET_ALLOWLIST ?? '')
      .split(',')
      .map((item) => item.trim().toLowerCase())
      .filter(Boolean),
  );
  if (!allowlist.has(authority)) {
    throw new Error('Grafana target is absent from ACCESS_TARGET_ALLOWLIST');
  }
  if (!target.pathname.endsWith('/')) target.pathname += '/';
  return target;
}

const agent = new https.Agent({
  ca: readFileSync(configuredPath('ACCESS_TARGET_CA_PATH')),
  cert: readFileSync(configuredPath('ACCESS_TARGET_CLIENT_CERT_PATH')),
  key: readFileSync(configuredPath('ACCESS_TARGET_CLIENT_KEY_PATH')),
  rejectUnauthorized: true,
  minVersion: 'TLSv1.2',
});

function basicAuthorization(username, password) {
  const source = Buffer.from(`${username}:${password}`, 'utf8');
  try {
    return `Basic ${source.toString('base64')}`;
  } finally {
    source.fill(0);
  }
}

async function verifyGrafana(configuration) {
  const target = normalizedTarget(configuration.targetUrl);
  const endpoint = new URL('api/admin/settings', target);
  let authorization = basicAuthorization(configuration.username, configuration.password);
  try {
    const status = await new Promise((resolveRequest, rejectRequest) => {
      const request = https.request(
        endpoint,
        {
          method: 'GET',
          agent,
          headers: { accept: 'application/json', authorization },
          timeout: 7_000,
        },
        (response) => {
          response.resume();
          response.on('end', () => resolveRequest(response.statusCode ?? 0));
        },
      );
      request.once('timeout', () => request.destroy(new Error('Grafana verification timed out')));
      request.once('error', rejectRequest);
      request.end();
    });
    if (status !== 200) {
      throw new Error(`Grafana rejected the supplied server administrator credentials with HTTP ${status}`);
    }
  } finally {
    authorization = '';
  }
}

const inputPath = resolve(readOption('--input-file'));
const configuration = JSON.parse(readFileSync(inputPath, 'utf8'));
try {
  await verifyGrafana(configuration.grafana);
  process.stdout.write('Grafana server administrator credentials verified.\n');
} finally {
  configuration.grafana.password = '';
  agent.destroy();
}
