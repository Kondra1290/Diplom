import { createHash } from 'node:crypto';
import {
  chmodSync,
  mkdtempSync,
  mkdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import process from 'node:process';

import pg from 'pg';
import ssh2 from 'ssh2';

import { createPostgresClientConfig } from './postgres-client-config.mjs';

const { utils: sshUtils } = ssh2;

const backendRoot = resolve(import.meta.dirname, '..');
const provisionScript = resolve(
  backendRoot,
  'scripts/provision-credential-reference.mjs',
);

process.loadEnvFile(resolve(backendRoot, '.env'));

function option(name, fallback) {
  const index = process.argv.indexOf(name);
  return index >= 0 && process.argv[index + 1]
    ? process.argv[index + 1]
    : fallback;
}

function requiredOption(name) {
  const value = option(name);
  if (!value) throw new Error(`Missing required option ${name}`);
  return value;
}

const projectUsername = requiredOption('--project-username')
  .trim()
  .toLowerCase();
const linuxUsername = option('--linux-username', projectUsername)
  .trim()
  .toLowerCase();
const resourceCode = option('--resource-code', 'ssh_broker').trim();
const targetUrl = new URL(option('--target-url', 'ssh://192.168.56.11:22'));
if (!targetUrl.pathname) targetUrl.pathname = '/';
const label = option(
  '--label',
  `SSH ${targetUrl.hostname} — ${projectUsername}`,
).trim();
const publicKeyOutput = option('--public-key-output');
const activateOnly = process.argv.includes('--activate-only');
const replaceExisting = process.argv.includes('--replace-existing');

for (const [name, value] of [
  ['project username', projectUsername],
  ['Linux username', linuxUsername],
]) {
  if (!/^[a-z_][a-z0-9_-]{0,31}$/.test(value)) {
    throw new Error(`${name} is invalid`);
  }
}

if (
  targetUrl.protocol !== 'ssh:' ||
  targetUrl.username ||
  targetUrl.password ||
  targetUrl.pathname !== '/' ||
  targetUrl.search ||
  targetUrl.hash
) {
  throw new Error('Target URL must use credential-free ssh://host:port/');
}

if (!activateOnly && !publicKeyOutput) {
  throw new Error('--public-key-output is required when generating a key');
}

const canonicalTargetUrl = targetUrl.toString();
const client = new pg.Client(createPostgresClientConfig());
await client.connect();

try {
  const resourceResult = await client.query(
    `SELECT code, connector_type, target_url
       FROM resources
      WHERE code = $1
        AND active = true`,
    [resourceCode],
  );
  const resource = resourceResult.rows[0];

  if (
    !resource ||
    resource.connector_type !== 'ssh_broker' ||
    new URL(resource.target_url).toString() !== canonicalTargetUrl
  ) {
    throw new Error('Active SSH resource does not match the requested target');
  }

  const assignmentResult = await client.query(
    `SELECT id
       FROM user_resource_access_policies
      WHERE username = $1
        AND resource_code = $2`,
    [projectUsername, resourceCode],
  );
  if (assignmentResult.rowCount !== 1) {
    throw new Error('The project user is not assigned to the SSH resource');
  }

  if (!activateOnly) {
    const outputPath = resolve(publicKeyOutput);
    const temporaryDirectory = mkdtempSync(
      resolve(tmpdir(), 'pam-ssh-credential-'),
    );
    const secretPath = resolve(temporaryDirectory, 'credential.json');
    const keyPair = sshUtils.generateKeyPairSync('ed25519', {
      comment: `pam:${projectUsername}@${targetUrl.hostname}`,
    });
    const publicParts = keyPair.public.trim().split(/\s+/);
    if (publicParts.length < 2 || publicParts[0] !== 'ssh-ed25519') {
      throw new Error('ssh2 generated an unexpected public key format');
    }
    const fingerprint = `SHA256:${createHash('sha256')
      .update(Buffer.from(publicParts[1], 'base64'))
      .digest('base64')
      .replace(/=+$/, '')}`;

    try {
      mkdirSync(dirname(outputPath), { recursive: true });
      writeFileSync(outputPath, `${keyPair.public.trim()}\n`, {
        encoding: 'utf8',
        mode: 0o644,
      });
      writeFileSync(
        secretPath,
        JSON.stringify({
          username: linuxUsername,
          privateKey: keyPair.private,
          publicKey: keyPair.public.trim(),
          publicKeyFingerprint: fingerprint,
        }),
        { encoding: 'utf8', mode: 0o600 },
      );
      chmodSync(secretPath, 0o600);

      const provisioned = spawnSync(
        process.execPath,
        [
          provisionScript,
          '--label',
          label,
          '--connector-type',
          'ssh_broker',
          '--target-url',
          canonicalTargetUrl,
          '--owner-username',
          projectUsername,
          '--account-type',
          'SERVICE_SIMPLE',
          '--secret',
          `root=${secretPath}`,
          ...(replaceExisting ? ['--replace-existing'] : []),
        ],
        {
          cwd: backendRoot,
          encoding: 'utf8',
          env: process.env,
          windowsHide: true,
        },
      );
      if (provisioned.status !== 0) {
        throw new Error(
          provisioned.stderr?.trim() || 'SSH credential provisioning failed',
        );
      }
    } finally {
      keyPair.private = '';
      rmSync(temporaryDirectory, { recursive: true, force: true });
    }

    process.stdout.write(
      `Ключ ${projectUsername} подготовлен; открытый ключ: ${outputPath}\n`,
    );
    process.stdout.write(
      'Сначала установите открытый ключ на целевом сервере, затем повторите команду с --activate-only.\n',
    );
  } else {
    const referenceResult = await client.query(
      `SELECT id
       FROM credential_references
      WHERE label = $1
        AND owner_username = $2
        AND connector_type = 'ssh_broker'
        AND target_url = $3
        AND active = true`,
      [label, projectUsername, canonicalTargetUrl],
    );
    const reference = referenceResult.rows[0];
    if (!reference) {
      throw new Error('Prepared personal SSH credential was not found');
    }

    await client.query('BEGIN');
    try {
      const updated = await client.query(
        `UPDATE user_resource_access_policies
          SET credential_reference_id = $1,
              assigned_at = now(),
              assigned_by = 'ssh-key-provisioning',
              last_reviewed_at = NULL,
              last_reviewed_by = NULL,
              review_due_at = now() + interval '90 days',
              updated_at = now()
        WHERE username = $2
          AND resource_code = $3`,
        [reference.id, projectUsername, resourceCode],
      );
      if (updated.rowCount !== 1) {
        throw new Error('SSH assignment disappeared during activation');
      }
      await client.query('COMMIT');
    } catch (error) {
      await client.query('ROLLBACK');
      throw error;
    }

    process.stdout.write(
      `Персональный SSH-реквизит назначен пользователю ${projectUsername}.\n`,
    );
  }
} finally {
  await client.end();
}
