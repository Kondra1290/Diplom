import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import process from 'node:process';

import pg from 'pg';

import { createPostgresClientConfig } from './postgres-client-config.mjs';

const backendRoot = resolve(import.meta.dirname, '..');
const projectRoot = resolve(backendRoot, '..');
const configureResourcePath = resolve(
  projectRoot,
  'vault/configure-resource.mjs',
);

process.loadEnvFile(resolve(backendRoot, '.env'));

function readOption(name) {
  const index = process.argv.indexOf(name);

  if (index < 0 || !process.argv[index + 1]) {
    throw new Error(`Missing required option ${name}`);
  }

  return process.argv[index + 1];
}

function readOptions(name) {
  const values = [];

  for (let index = 0; index < process.argv.length; index += 1) {
    if (process.argv[index] === name && process.argv[index + 1]) {
      values.push(process.argv[index + 1]);
    }
  }

  return values;
}

const label = readOption('--label').trim();
const replaceExisting = process.argv.includes('--replace-existing');
const connectorType = readOption('--connector-type').trim();
const accountTypeIndex = process.argv.indexOf('--account-type');
const accountType =
  accountTypeIndex >= 0 && process.argv[accountTypeIndex + 1]
    ? process.argv[accountTypeIndex + 1].trim()
    : 'INTERACTIVE_ADMIN';
const ownerOptionIndex = process.argv.indexOf('--owner-username');
const ownerUsername =
  ownerOptionIndex >= 0 && process.argv[ownerOptionIndex + 1]
    ? process.argv[ownerOptionIndex + 1].trim().toLowerCase()
    : null;
const parsedTargetUrl = new URL(readOption('--target-url'));
parsedTargetUrl.hash = '';

if (parsedTargetUrl.pathname !== '/') {
  parsedTargetUrl.pathname = `${parsedTargetUrl.pathname.replace(/\/+$/, '')}/`;
}

const targetUrl = parsedTargetUrl.toString();
const secretOptions = readOptions('--secret');
const legacySecretIndex = process.argv.indexOf('--secret-file');
const secretInputs =
  secretOptions.length > 0
    ? secretOptions
    : legacySecretIndex >= 0 && process.argv[legacySecretIndex + 1]
      ? [`root=${process.argv[legacySecretIndex + 1]}`]
      : [];

if (
  ![
    'http_basic',
    'demo_cookie_proxy',
    'grafana_basic_proxy',
    'form_cookie_proxy',
    'postgres_broker',
    'ssh_broker',
    'mail_broker',
  ].includes(connectorType)
) {
  throw new Error('Unsupported connector type');
}

if (!['https:', 'postgresql:', 'ssh:'].includes(parsedTargetUrl.protocol)) {
  throw new Error('Target URL must use HTTPS, PostgreSQL or SSH');
}

if (secretInputs.length === 0) {
  throw new Error('At least one --secret <suffix=file> option is required');
}

const secrets = secretInputs.map((value) => {
  const separator = value.indexOf('=');

  if (separator < 1) {
    throw new Error('Secret mapping must use suffix=file syntax');
  }

  const suffix = value.slice(0, separator);
  const secretFile = resolve(value.slice(separator + 1));

  if (
    suffix !== 'root' &&
    (!/^[A-Za-z0-9._-]{1,128}$/.test(suffix) || suffix === '..')
  ) {
    throw new Error('Secret suffix is invalid');
  }

  if (!existsSync(secretFile)) {
    throw new Error(`Temporary credential file was not found for ${suffix}`);
  }

  return { suffix, secretFile };
});

if (label.length < 2 || label.length > 255) {
  throw new Error('Credential label must contain between 2 and 255 characters');
}

if (
  ownerUsername !== null &&
  !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(ownerUsername)
) {
  throw new Error('Owner username is invalid');
}

if (
  ![
    'INTERACTIVE_ADMIN',
    'SERVICE_SIMPLE',
    'SERVICE_DEPENDENT',
    'EMERGENCY',
  ].includes(accountType)
) {
  throw new Error('Account type is invalid');
}

if (connectorType === 'ssh_broker' && !ownerUsername) {
  throw new Error('--owner-username is required for SSH credentials');
}

let id = randomUUID();
const vaultMount = 'secret';
let vaultPath = `resources/${id}`;
const client = new pg.Client(createPostgresClientConfig());

await client.connect();

try {
  const existingResult = await client.query(
    'SELECT id, vault_mount, vault_path, connector_type, target_url, owner_username, account_type FROM credential_references WHERE label = $1',
    [label],
  );
  const existing = existingResult.rows[0];
  let inserted = false;

  if (existing) {
    if (!replaceExisting) {
      throw new Error('A credential reference with this label already exists');
    }

    if (
      existing.vault_mount !== vaultMount ||
      existing.connector_type !== connectorType ||
      new URL(existing.target_url).toString() !== targetUrl ||
      (existing.owner_username ?? null) !== ownerUsername ||
      existing.account_type !== accountType
    ) {
      throw new Error(
        'The existing credential reference has a different target profile',
      );
    }

    id = existing.id;
    vaultPath = existing.vault_path;
  } else {
    await client.query(
      'INSERT INTO credential_references (id, label, vault_mount, vault_path, owner_username, connector_type, target_url, account_type, active) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, false)',
      [
        id,
        label,
        vaultMount,
        vaultPath,
        ownerUsername,
        connectorType,
        targetUrl,
        accountType,
      ],
    );
    inserted = true;
  }

  for (const secret of secrets) {
    const configured = spawnSync(
      process.execPath,
      [
        configureResourcePath,
        '--mount',
        vaultMount,
        '--path',
        secret.suffix === 'root' ? vaultPath : `${vaultPath}/${secret.suffix}`,
        '--secret-file',
        secret.secretFile,
        ...(replaceExisting ? ['--overwrite'] : []),
      ],
      {
        cwd: projectRoot,
        encoding: 'utf8',
        env: process.env,
        windowsHide: true,
      },
    );

    if (configured.status !== 0) {
      if (inserted) {
        await client.query('DELETE FROM credential_references WHERE id = $1', [
          id,
        ]);
      }
      throw new Error(
        configured.stderr?.trim() ||
          'Vault rejected the credential provisioning operation',
      );
    }
  }

  await client.query(
    'UPDATE credential_references SET active = true, updated_at = now() WHERE id = $1',
    [id],
  );

  process.stdout.write(
    `Служебная учётная запись «${label}» ${existing ? 'обновлена' : 'зарегистрирована'}. Идентификатор: ${id}\n`,
  );
  process.stdout.write(
    'Путь Vault и значение секрета не выводились. Обновите каталог в консоли управления.\n',
  );
} finally {
  await client.end();
}
