import { createDecipheriv, privateDecrypt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { getVaultRuntimeConfiguration } from './runtime-config.mjs';

const root = resolve(import.meta.dirname, '..');
const vaultExecutable = resolve(import.meta.dirname, 'vault.exe');
const vaultRuntime = getVaultRuntimeConfiguration();
const privateKeyPath = resolve(root, 'backend/certs/server-key.pem');
const bootstrapPath = resolve(import.meta.dirname, 'runtime/bootstrap.encrypted.json');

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

function runVault(args, token, allowFailure = false) {
  const result = spawnSync(vaultExecutable, args, {
    cwd: root,
    encoding: 'utf8',
    env: {
      ...process.env,
      ...vaultRuntime.clientEnvironment,
      VAULT_TOKEN: token,
    },
  });
  if (result.status !== 0 && !allowFailure) {
    throw new Error(result.stderr.trim() || `Vault exited with ${result.status}`);
  }
  return result;
}

function listAccessors(roleName, rootToken) {
  const result = runVault(
    ['list', '-format=json', `auth/approle/role/${roleName}/secret-id`],
    rootToken,
    true,
  );
  if (result.status !== 0) return [];
  const parsed = JSON.parse(result.stdout);
  return Array.isArray(parsed) ? parsed : (parsed.data?.keys ?? []);
}

function destroyAccessors(roleName, rootToken) {
  for (const accessor of listAccessors(roleName, rootToken)) {
    runVault(
      [
        'write',
        `auth/approle/role/${roleName}/secret-id-accessor/destroy`,
        `secret_id_accessor=${accessor}`,
      ],
      rootToken,
    );
  }
}

function issue(roleName, rootToken) {
  destroyAccessors(roleName, rootToken);
  const result = runVault(
    [
      'write',
      '-wrap-ttl=5m',
      '-f',
      '-format=json',
      `auth/approle/role/${roleName}/secret-id`,
    ],
    rootToken,
  );
  const parsed = JSON.parse(result.stdout);
  const token = parsed.wrap_info?.token;
  if (typeof token !== 'string' || !token) {
    throw new Error(`Vault did not return a wrapping token for ${roleName}`);
  }
  return token;
}

const rootToken = readRootToken();
try {
  process.stdout.write(
    JSON.stringify({
      backend: issue('password-manager-backend', rootToken),
      rotation: issue('password-manager-rotator', rootToken),
    }),
  );
} finally {
  // JavaScript strings cannot be physically zeroed. The reference is scoped to
  // this short-lived process and is never printed or written to a file.
}
