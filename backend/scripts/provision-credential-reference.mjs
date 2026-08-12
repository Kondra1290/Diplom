import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import process from 'node:process';

import pg from 'pg';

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

const label = readOption('--label').trim();
const secretFile = resolve(readOption('--secret-file'));

if (label.length < 2 || label.length > 255) {
  throw new Error('Credential label must contain between 2 and 255 characters');
}

if (!existsSync(secretFile)) {
  throw new Error('Temporary credential file was not found');
}

const id = randomUUID();
const vaultMount = 'secret';
const vaultPath = `resources/${id}`;
const client = new pg.Client({
  host: process.env.PGHOST,
  port: Number(process.env.PGPORT),
  user: process.env.PGUSER,
  password: process.env.PGPASSWORD,
  database: process.env.PGDATABASE,
});

await client.connect();

try {
  await client.query(
    'INSERT INTO credential_references (id, label, vault_mount, vault_path, active) VALUES ($1, $2, $3, $4, false)',
    [id, label, vaultMount, vaultPath],
  );

  const configured = spawnSync(
    process.execPath,
    [
      configureResourcePath,
      '--mount',
      vaultMount,
      '--path',
      vaultPath,
      '--secret-file',
      secretFile,
    ],
    {
      cwd: projectRoot,
      encoding: 'utf8',
      env: process.env,
      windowsHide: true,
    },
  );

  if (configured.status !== 0) {
    await client.query('DELETE FROM credential_references WHERE id = $1', [id]);
    throw new Error(
      configured.stderr?.trim() ||
        'Vault rejected the credential provisioning operation',
    );
  }

  await client.query(
    'UPDATE credential_references SET active = true, updated_at = now() WHERE id = $1',
    [id],
  );

  process.stdout.write(
    `Служебная учётная запись «${label}» зарегистрирована. Идентификатор: ${id}\n`,
  );
  process.stdout.write(
    'Путь Vault и значение секрета не выводились. Обновите каталог в консоли управления.\n',
  );
} finally {
  await client.end();
}
