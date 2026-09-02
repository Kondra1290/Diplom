import { createDecipheriv, privateDecrypt } from 'node:crypto';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import { request } from 'node:https';
import { isAbsolute, resolve } from 'node:path';

import { Client } from 'ldapts';

import { getVaultRuntimeConfiguration } from '../../vault/runtime-config.mjs';

const projectRoot = resolve(import.meta.dirname, '../..');
const backendRoot = resolve(projectRoot, 'backend');
const privateKeyPath = resolve(backendRoot, 'certs/server-key.pem');
const bootstrapPath = resolve(
  projectRoot,
  'vault/runtime/bootstrap.encrypted.json',
);
const envelopePath = resolve(
  projectRoot,
  'vault/runtime/ldap-service-account-recovery.bin',
);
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

if (!existsSync(envelopePath)) {
  throw new Error(
    `Encrypted LDAP recovery envelope not found: ${envelopePath}`,
  );
}

if (!expectedBindDn || !ldapUrl || !ldapCaSetting) {
  throw new Error('LDAP management recovery settings are incomplete');
}

if (!ldapUrl.toLowerCase().startsWith('ldaps://')) {
  throw new Error('LDAP management recovery requires LDAPS');
}

const ldapCaPath = isAbsolute(ldapCaSetting)
  ? ldapCaSetting
  : resolve(backendRoot, ldapCaSetting);

function readBootstrap() {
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
    return JSON.parse(plaintext.toString('utf8'));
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

async function verifyLdapCredential(username, password) {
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
  } finally {
    await client.unbind().catch(() => undefined);
  }
}

const encryptedEnvelope = readFileSync(envelopePath);
const plaintext = privateDecrypt(
  {
    key: readFileSync(privateKeyPath),
    oaepHash: 'sha256',
  },
  encryptedEnvelope,
);
encryptedEnvelope.fill(0);

let credential;
let bootstrap;

try {
  credential = JSON.parse(plaintext.toString('utf8'));
  plaintext.fill(0);

  if (
    typeof credential.username !== 'string' ||
    typeof credential.password !== 'string' ||
    credential.username.toLowerCase() !== expectedBindDn.toLowerCase() ||
    credential.password.length < 32
  ) {
    throw new Error('Encrypted LDAP recovery envelope is invalid');
  }

  await verifyLdapCredential(credential.username, credential.password);
  bootstrap = readBootstrap();

  const metadataResponse = await vaultRequest(
    'GET',
    `/v1/${encodeURIComponent(secretMount)}/metadata/${secretPath}`,
    bootstrap.root_token,
  );

  if (metadataResponse.status !== 200) {
    const details = Array.isArray(metadataResponse.body?.errors)
      ? metadataResponse.body.errors.join('; ')
      : 'no error details returned';
    throw new Error(
      `Vault recovery metadata read failed with HTTP ${metadataResponse.status}: ${details}`,
    );
  }

  const currentVersion = Number(metadataResponse.body?.data?.current_version);
  if (!Number.isSafeInteger(currentVersion) || currentVersion < 1) {
    throw new Error('Vault recovery metadata did not contain a valid version');
  }

  const response = await vaultRequest(
    'POST',
    `/v1/${encodeURIComponent(secretMount)}/data/${secretPath}`,
    bootstrap.root_token,
    {
      options: { cas: currentVersion },
      data: {
        username: credential.username,
        password: credential.password,
      },
    },
  );

  if (response.status !== 200) {
    const details = Array.isArray(response.body?.errors)
      ? response.body.errors.join('; ')
      : 'no error details returned';
    throw new Error(
      `Vault recovery write failed with HTTP ${response.status}: ${details}`,
    );
  }

  rmSync(envelopePath, { force: true });
  process.stdout.write(
    'LDAP service-account credential was verified and synchronized with Vault.\n',
  );
} finally {
  plaintext.fill(0);

  if (credential) {
    credential.username = '';
    credential.password = '';
  }

  if (bootstrap) bootstrap.root_token = '';
}
