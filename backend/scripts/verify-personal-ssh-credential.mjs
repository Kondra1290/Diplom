import { createDecipheriv, createHash, privateDecrypt } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import process from 'node:process';

import pg from 'pg';
import ssh2 from 'ssh2';

import { getVaultRuntimeConfiguration } from '../../vault/runtime-config.mjs';
import { createPostgresClientConfig } from './postgres-client-config.mjs';

const { Client } = ssh2;
const backendRoot = resolve(import.meta.dirname, '..');
const projectRoot = resolve(backendRoot, '..');
const vaultExecutable = resolve(projectRoot, 'vault/vault.exe');
const bootstrapPath = resolve(
  projectRoot,
  'vault/runtime/bootstrap.encrypted.json',
);
const privateKeyPath = resolve(backendRoot, 'certs/server-key.pem');
const vaultRuntime = getVaultRuntimeConfiguration();

process.loadEnvFile(resolve(backendRoot, '.env'));

function requiredOption(name) {
  const index = process.argv.indexOf(name);
  if (index < 0 || !process.argv[index + 1]) {
    throw new Error(`Missing required option ${name}`);
  }
  return process.argv[index + 1];
}

function readBootstrap() {
  const envelope = JSON.parse(readFileSync(bootstrapPath, 'utf8'));
  const encryptionKey = privateDecrypt(
    {
      key: readFileSync(privateKeyPath),
      oaepHash: 'sha256',
    },
    Buffer.from(envelope.wrappedKey, 'base64'),
  );
  try {
    const decipher = createDecipheriv(
      'aes-256-gcm',
      encryptionKey,
      Buffer.from(envelope.initializationVector, 'base64'),
    );
    decipher.setAuthTag(Buffer.from(envelope.authenticationTag, 'base64'));
    return JSON.parse(
      Buffer.concat([
        decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
        decipher.final(),
      ]).toString('utf8'),
    );
  } finally {
    encryptionKey.fill(0);
  }
}

function readVaultSecret(mount, path) {
  const bootstrap = readBootstrap();
  const result = spawnSync(
    vaultExecutable,
    ['kv', 'get', `-mount=${mount}`, '-format=json', path],
    {
      cwd: projectRoot,
      encoding: 'utf8',
      env: {
        ...process.env,
        ...vaultRuntime.clientEnvironment,
        VAULT_TOKEN: bootstrap.root_token,
      },
      windowsHide: true,
      maxBuffer: 2 * 1024 * 1024,
    },
  );
  bootstrap.root_token = '';
  if (result.status !== 0) {
    throw new Error(result.stderr?.trim() || 'Vault credential read failed');
  }
  return JSON.parse(result.stdout).data?.data;
}

function expectedHostFingerprint(authority) {
  for (const entry of (process.env.SSH_HOST_KEY_ALLOWLIST ?? '').split(',')) {
    const separator = entry.indexOf('=');
    if (
      separator > 0 &&
      entry.slice(0, separator).trim().toLowerCase() === authority
    ) {
      return entry
        .slice(separator + 1)
        .trim()
        .replace(/^SHA256:/, '')
        .replace(/=+$/, '');
    }
  }
  throw new Error(`Pinned SSH host key is missing for ${authority}`);
}

async function verifySshLogin(target, secret) {
  const hostname = target.hostname.toLowerCase();
  const port = Number(target.port || 22);
  const authority = `${hostname}:${port}`;
  const expected = expectedHostFingerprint(authority);
  const client = new Client();

  try {
    await new Promise((resolveConnection, rejectConnection) => {
      client.once('ready', resolveConnection);
      client.once('error', rejectConnection);
      client.connect({
        host: hostname,
        port,
        username: secret.username,
        privateKey: secret.privateKey,
        readyTimeout: 10_000,
        algorithms: { serverHostKey: ['ssh-ed25519'] },
        hostVerifier: (key) =>
          createHash('sha256')
            .update(key)
            .digest('base64')
            .replace(/=+$/, '') === expected,
      });
    });

    const output = await new Promise((resolveCommand, rejectCommand) => {
      client.exec('id -un', (error, channel) => {
        if (error) {
          rejectCommand(error);
          return;
        }
        const chunks = [];
        const errors = [];
        channel.on('data', (chunk) => chunks.push(Buffer.from(chunk)));
        channel.stderr.on('data', (chunk) => errors.push(Buffer.from(chunk)));
        channel.once('close', (code) => {
          if (code === 0) {
            resolveCommand(Buffer.concat(chunks).toString('utf8').trim());
          } else {
            rejectCommand(
              new Error(
                Buffer.concat(errors).toString('utf8').trim() ||
                  `SSH verification command exited with ${code}`,
              ),
            );
          }
        });
      });
    });

    if (output !== secret.username) {
      throw new Error('SSH server returned an unexpected Linux identity');
    }

    await new Promise((resolveShell, rejectShell) => {
      const marker = '__PAM_INTERACTIVE_SHELL_OK__';
      const timeout = setTimeout(() => {
        rejectShell(new Error('Interactive SSH shell verification timed out'));
      }, 10_000);
      client.shell(
        { term: 'xterm-256color', cols: 80, rows: 24 },
        (error, channel) => {
          if (error) {
            clearTimeout(timeout);
            rejectShell(error);
            return;
          }
          let output = '';
          const finish = (errorToReport) => {
            clearTimeout(timeout);
            channel.removeAllListeners();
            if (errorToReport) rejectShell(errorToReport);
            else resolveShell();
          };
          channel.on('data', (chunk) => {
            output = (output + Buffer.from(chunk).toString('utf8')).slice(
              -64 * 1024,
            );
            if (output.includes(marker)) finish();
          });
          channel.stderr.on('data', (chunk) => {
            output = (output + Buffer.from(chunk).toString('utf8')).slice(
              -64 * 1024,
            );
          });
          channel.once('error', finish);
          channel.once('close', () => {
            if (!output.includes(marker)) {
              finish(
                new Error('Interactive SSH shell closed before validation'),
              );
            }
          });
          channel.write(`printf '${marker}\n'; exit\n`);
        },
      );
    });
  } finally {
    client.end();
  }
}

const projectUsername = requiredOption('--project-username')
  .trim()
  .toLowerCase();
const resourceCode = requiredOption('--resource-code').trim();
const client = new pg.Client(createPostgresClientConfig());
await client.connect();

let secret;
try {
  const result = await client.query(
    `SELECT reference.vault_mount,
            reference.vault_path,
            reference.target_url,
            reference.owner_username
       FROM credential_references reference
      WHERE reference.label = $1
        AND reference.connector_type = 'ssh_broker'
        AND reference.active = true`,
    [`SSH 192.168.56.11 — ${projectUsername}`],
  );
  const reference = result.rows[0];
  if (!reference || reference.owner_username !== projectUsername) {
    throw new Error('Personal SSH credential reference was not found');
  }

  const resource = await client.query(
    `SELECT target_url
       FROM resources
      WHERE code = $1
        AND connector_type = 'ssh_broker'
        AND active = true`,
    [resourceCode],
  );
  if (
    resource.rowCount !== 1 ||
    new URL(resource.rows[0].target_url).toString() !==
      new URL(reference.target_url).toString()
  ) {
    throw new Error('SSH resource and credential target do not match');
  }

  secret = readVaultSecret(reference.vault_mount, reference.vault_path);
  if (
    !secret ||
    typeof secret.username !== 'string' ||
    typeof secret.privateKey !== 'string'
  ) {
    throw new Error('Vault does not contain an SSH private key credential');
  }
  await verifySshLogin(new URL(reference.target_url), secret);
  process.stdout.write(
    `SSH-вход проверен: ${projectUsername} → ${secret.username}.\n`,
  );
} finally {
  if (secret) {
    secret.privateKey = '';
    if (typeof secret.passphrase === 'string') secret.passphrase = '';
  }
  await client.end();
}
