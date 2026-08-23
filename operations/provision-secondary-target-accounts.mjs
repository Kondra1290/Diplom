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

  if (!value) {
    throw new Error(`Missing ${name}`);
  }

  return isAbsolute(value) ? value : resolve(backendRoot, value);
}

function normalizeTarget(value) {
  const target = new URL(value);
  target.hash = '';

  if (target.protocol !== 'https:' || target.username || target.password) {
    throw new Error('Target account provisioning requires a credential-free HTTPS URL');
  }

  const authority = `${target.hostname.toLowerCase()}:${target.port || '443'}`;
  const allowlist = new Set(
    (process.env.ACCESS_TARGET_ALLOWLIST ?? '')
      .split(',')
      .map((item) => item.trim().toLowerCase())
      .filter(Boolean),
  );

  if (!allowlist.has(authority)) {
    throw new Error('Target is absent from ACCESS_TARGET_ALLOWLIST');
  }

  if (!target.pathname.endsWith('/')) {
    target.pathname += '/';
  }

  return target;
}

const httpsAgent = new https.Agent({
  ca: readFileSync(configuredPath('ACCESS_TARGET_CA_PATH')),
  cert: readFileSync(configuredPath('ACCESS_TARGET_CLIENT_CERT_PATH')),
  key: readFileSync(configuredPath('ACCESS_TARGET_CLIENT_KEY_PATH')),
  rejectUnauthorized: true,
  minVersion: 'TLSv1.2',
});

async function requestJson(url, { method = 'GET', headers = {}, body } = {}) {
  let serialized = body === undefined ? undefined : JSON.stringify(body);
  const requestBody = serialized === undefined ? undefined : Buffer.from(serialized, 'utf8');
  serialized = undefined;

  try {
    return await new Promise((resolveRequest, rejectRequest) => {
      const request = https.request(
        url,
        {
          method,
          agent: httpsAgent,
          headers: {
            accept: 'application/json',
            ...headers,
            ...(requestBody
              ? {
                  'content-type': 'application/json',
                  'content-length': String(requestBody.length),
                }
              : {}),
          },
          timeout: 7_000,
        },
        (response) => {
          const chunks = [];
          let length = 0;

          response.on('data', (chunk) => {
            length += chunk.length;

            if (length > 64 * 1024) {
              response.destroy(new Error('Target response is too large'));
              return;
            }

            chunks.push(chunk);
          });
          response.on('end', () => {
            const responseBuffer = Buffer.concat(chunks);

            try {
              const text = responseBuffer.toString('utf8');
              const data = text ? JSON.parse(text) : {};
              resolveRequest({ status: response.statusCode ?? 0, data });
            } catch {
              rejectRequest(new Error('Target returned invalid JSON'));
            } finally {
              responseBuffer.fill(0);
              for (const chunk of chunks) chunk.fill(0);
            }
          });
        },
      );

      request.once('timeout', () => request.destroy(new Error('Target request timed out')));
      request.once('error', rejectRequest);

      if (requestBody) request.write(requestBody);
      request.end();
    });
  } finally {
    requestBody?.fill(0);
  }
}

function basicAuthorization(username, password) {
  const source = Buffer.from(`${username}:${password}`, 'utf8');

  try {
    return `Basic ${source.toString('base64')}`;
  } finally {
    source.fill(0);
  }
}

async function provisionDemo(account) {
  const target = normalizeTarget(account.targetUrl);
  const endpoint = new URL('api/accounts', target);
  const response = await requestJson(endpoint, {
    method: 'POST',
    body: {
      username: account.username,
      password: account.password,
      replace: true,
    },
  });

  if (response.status !== 201) {
    throw new Error(`Demo resource account provisioning failed with HTTP ${response.status}`);
  }
}

async function provisionGrafana(configuration) {
  const target = normalizeTarget(configuration.targetUrl);
  let authorization = basicAuthorization(
    configuration.administratorUsername,
    configuration.administratorPassword,
  );

  try {
    const createResponse = await requestJson(new URL('api/admin/users', target), {
      method: 'POST',
      headers: { authorization },
      body: {
        name: configuration.name,
        email: configuration.email,
        login: configuration.username,
        password: configuration.password,
      },
    });

    if (createResponse.status >= 200 && createResponse.status < 300) return;

    if (![409, 412].includes(createResponse.status)) {
      throw new Error(`Grafana account creation failed with HTTP ${createResponse.status}`);
    }

    const lookupUrl = new URL('api/users/lookup', target);
    lookupUrl.searchParams.set('loginOrEmail', configuration.username);
    const lookupResponse = await requestJson(lookupUrl, {
      headers: { authorization },
    });
    const userId = lookupResponse.data?.id;

    if (lookupResponse.status !== 200 || !Number.isSafeInteger(userId)) {
      throw new Error('Grafana existing account lookup failed');
    }

    const updateResponse = await requestJson(
      new URL(`api/admin/users/${userId}/password`, target),
      {
        method: 'PUT',
        headers: { authorization },
        body: { password: configuration.password },
      },
    );

    if (updateResponse.status < 200 || updateResponse.status >= 300) {
      throw new Error(`Grafana password update failed with HTTP ${updateResponse.status}`);
    }
  } finally {
    authorization = '';
  }
}

const inputPath = resolve(readOption('--input-file'));
const configuration = JSON.parse(readFileSync(inputPath, 'utf8'));

try {
  if (configuration.grafana) {
    await provisionGrafana(configuration.grafana);
    process.stdout.write(
      `Target account is ready: ${configuration.grafana.username}\n`,
    );
  }

  for (const account of configuration.demoAccounts ?? []) {
    await provisionDemo(account);
    process.stdout.write(`Target account is ready: ${account.username}\n`);
  }
} finally {
  if (configuration.grafana) {
    configuration.grafana.administratorPassword = '';
    configuration.grafana.password = '';
  }

  for (const account of configuration.demoAccounts ?? []) {
    account.password = '';
  }

  httpsAgent.destroy();
}
