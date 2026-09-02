import { createDecipheriv, privateDecrypt } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { request } from 'node:https';
import { isAbsolute, resolve } from 'node:path';

import { Client } from 'ldapts';

import { getVaultRuntimeConfiguration } from '../../vault/runtime-config.mjs';

const projectRoot = resolve(import.meta.dirname, '../..');
const backendRoot = resolve(projectRoot, 'backend');
const bootstrapPath = resolve(
  projectRoot,
  'vault/runtime/bootstrap.encrypted.json',
);
const privateKeyPath = resolve(backendRoot, 'certs/server-key.pem');
const runtime = getVaultRuntimeConfiguration();
const secretMount =
  runtime.settings.get('LDAP_MANAGEMENT_VAULT_MOUNT') ?? 'secret';
const secretPath =
  runtime.settings.get('LDAP_MANAGEMENT_VAULT_PATH') ?? 'ldap-service-account';
const expectedBindDn = runtime.settings.get('LDAP_MANAGEMENT_BIND_DN')?.trim();
const ldapUrl = runtime.settings.get('LDAP_URL');
const ldapCaSetting = runtime.settings.get('LDAP_CA_PATH');
const ldapServerName =
  runtime.settings.get('LDAP_TLS_SERVER_NAME') ?? 'ldap.corp.test';

if (!expectedBindDn || !ldapUrl || !ldapCaSetting) {
  throw new Error('LDAP management recovery settings are incomplete');
}

if (!ldapUrl.toLowerCase().startsWith('ldaps://')) {
  throw new Error('LDAP management recovery requires LDAPS');
}

const ldapCaPath = isAbsolute(ldapCaSetting)
  ? ldapCaSetting
  : resolve(backendRoot, ldapCaSetting);

if (!existsSync(ldapCaPath)) {
  throw new Error(`LDAP CA certificate not found: ${ldapCaPath}`);
}

function readRootToken() {
  const envelope = JSON.parse(readFileSync(bootstrapPath, 'utf8'));
  const encryptionKey = privateDecrypt(
    { key: readFileSync(privateKeyPath), oaepHash: 'sha256' },
    Buffer.from(envelope.wrappedKey, 'base64'),
  );
  const decipher = createDecipheriv(
    'aes-256-gcm',
    encryptionKey,
    Buffer.from(envelope.initializationVector, 'base64'),
  );
  decipher.setAuthTag(Buffer.from(envelope.authenticationTag, 'base64'));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
    decipher.final(),
  ]);

  try {
    return JSON.parse(plaintext.toString('utf8')).root_token;
  } finally {
    encryptionKey.fill(0);
    plaintext.fill(0);
  }
}

function vaultRequest(method, pathname, rootToken, body) {
  const url = new URL(pathname, runtime.address);
  const payload =
    body === undefined ? undefined : Buffer.from(JSON.stringify(body));

  return new Promise((resolveRequest, rejectRequest) => {
    const req = request(
      url,
      {
        method,
        ca: readFileSync(runtime.caPath),
        rejectUnauthorized: true,
        servername: url.hostname,
        headers: {
          'X-Vault-Token': rootToken,
          ...(payload
            ? {
                'Content-Type': 'application/json',
                'Content-Length': payload.length,
              }
            : {}),
        },
      },
      (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => {
          const responseBody = Buffer.concat(chunks);

          try {
            resolveRequest({
              status: response.statusCode ?? 0,
              body: responseBody.length
                ? JSON.parse(responseBody.toString('utf8'))
                : {},
            });
          } catch (error) {
            rejectRequest(error);
          } finally {
            responseBody.fill(0);
            for (const chunk of chunks) chunk.fill(0);
          }
        });
      },
    );

    req.on('error', rejectRequest);
    req.on('finish', () => payload?.fill(0));

    if (payload) {
      req.write(payload);
    }

    req.end();
  });
}

async function credentialMatchesLdap(username, password) {
  const client = new Client({
    url: ldapUrl,
    connectTimeout: 5000,
    timeout: 5000,
    tlsOptions: {
      ca: readFileSync(ldapCaPath),
      rejectUnauthorized: true,
      servername: ldapServerName,
    },
  });

  try {
    await client.bind(username, password);
    return true;
  } catch {
    return false;
  } finally {
    await client.unbind().catch(() => undefined);
  }
}

let rootToken = readRootToken();
let recoveredCredential;
let readableVersionCount = 0;
let credentialVersionCount = 0;
let bindFailureCount = 0;

try {
  const metadataResponse = await vaultRequest(
    'GET',
    `/v1/${encodeURIComponent(secretMount)}/metadata/${secretPath}`,
    rootToken,
  );

  if (metadataResponse.status !== 200) {
    throw new Error(
      `Vault metadata request failed with HTTP ${metadataResponse.status}`,
    );
  }

  const currentVersion = Number(metadataResponse.body.data?.current_version);
  if (!Number.isSafeInteger(currentVersion) || currentVersion < 0) {
    throw new Error('Vault returned an invalid current KV version');
  }

  const versions = Object.keys(metadataResponse.body.data?.versions ?? {})
    .map(Number)
    .filter(Number.isSafeInteger)
    .sort((left, right) => right - left);

  for (const version of versions) {
    const response = await vaultRequest(
      'GET',
      `/v1/${encodeURIComponent(secretMount)}/data/${secretPath}?version=${version}`,
      rootToken,
    );

    if (response.status !== 200) continue;
    readableVersionCount += 1;

    const secret = response.body.data?.data;
    const username =
      typeof secret?.username === 'string' ? secret.username : '';
    const password =
      typeof secret?.password === 'string' ? secret.password : '';

    if (username.toLowerCase() === expectedBindDn.toLowerCase() && password) {
      credentialVersionCount += 1;

      if (await credentialMatchesLdap(username, password)) {
        recoveredCredential = { username, password, sourceVersion: version };
        break;
      }

      bindFailureCount += 1;
    }

    if (secret) {
      secret.username = '';
      secret.password = '';
    }
  }

  if (!recoveredCredential) {
    throw new Error(
      `No Vault version matches the current LDAP service-account password ` +
        `(readable=${readableVersionCount}, credentials=${credentialVersionCount}, ` +
        `bindFailures=${bindFailureCount})`,
    );
  }

  const writeResponse = await vaultRequest(
    'POST',
    `/v1/${encodeURIComponent(secretMount)}/data/${secretPath}`,
    rootToken,
    {
      options: {
        cas: currentVersion,
      },
      data: {
        username: recoveredCredential.username,
        password: recoveredCredential.password,
      },
    },
  );

  if (writeResponse.status !== 200) {
    const details = Array.isArray(writeResponse.body?.errors)
      ? writeResponse.body.errors.join('; ')
      : 'no error details returned';
    throw new Error(
      `Vault recovery write failed with HTTP ${writeResponse.status}: ${details}`,
    );
  }

  process.stdout.write(
    `LDAP service-account secret recovered from verified Vault version ${recoveredCredential.sourceVersion}.\n`,
  );
} finally {
  rootToken = '';

  if (recoveredCredential) {
    recoveredCredential.username = '';
    recoveredCredential.password = '';
  }
}
