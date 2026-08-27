import { createDecipheriv, privateDecrypt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { getVaultRuntimeConfiguration } from './runtime-config.mjs';

const projectRoot = resolve(import.meta.dirname, '..');
const vaultExecutable = resolve(import.meta.dirname, 'vault.exe');
const privateKeyPath = resolve(projectRoot, 'backend/certs/server-key.pem');
const bootstrapPath = resolve(import.meta.dirname, 'runtime/bootstrap.encrypted.json');
const vaultRuntime = getVaultRuntimeConfiguration();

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

function runVault(args, token) {
  const result = spawnSync(vaultExecutable, args, {
    cwd: projectRoot,
    encoding: 'utf8',
    env: {
      ...process.env,
      ...vaultRuntime.clientEnvironment,
      VAULT_TOKEN: token,
    },
  });
  if (result.status !== 0) {
    throw new Error(result.stderr.trim() || `Vault exited with ${result.status}`);
  }
  return result.stdout;
}

let rootToken = readRootToken();
try {
  const devices = JSON.parse(runVault(['audit', 'list', '-format=json'], rootToken));
  const paths = Object.keys(devices);
  for (const path of paths) {
    runVault(['audit', 'disable', path], rootToken);
  }
  process.stdout.write(
    `Disabled ${paths.length} audit device configuration(s) before cross-platform file-storage migration. Existing log files were not deleted.\n`,
  );
} finally {
  rootToken = '';
}

