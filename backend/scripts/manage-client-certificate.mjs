import { X509Certificate } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import process from 'node:process';

import pg from 'pg';

process.loadEnvFile('.env');

const [action, certificatePath] = process.argv.slice(2);
const supportedActions = new Set(['revoke', 'suspend', 'restore', 'status']);

if (!supportedActions.has(action) || !certificatePath) {
  throw new Error(
    'Usage: node ./scripts/manage-client-certificate.mjs <revoke|suspend|restore|status> <certificate.pem>',
  );
}

if (!existsSync(certificatePath)) {
  throw new Error(`Certificate file was not found: ${certificatePath}`);
}

const certificate = new X509Certificate(readFileSync(certificatePath));
const serialNumber = certificate.serialNumber
  .replaceAll(':', '')
  .trim()
  .toUpperCase();
const commonName =
  certificate.subject
    .split(/\r?\n/)
    .find((part) => part.startsWith('CN='))
    ?.slice(3) ?? null;

const { Client } = pg;
const database = new Client({
  host: process.env.PGHOST,
  port: Number(process.env.PGPORT),
  user: process.env.PGUSER,
  password: process.env.PGPASSWORD,
  database: process.env.PGDATABASE,
});

await database.connect();

try {
  if (action === 'revoke') {
    await database.query(
      `INSERT INTO revoked_client_certificates (
         serial_number,
         common_name,
         reason,
         active,
         revoked_at,
         restored_at,
         lifecycle_status
       )
       VALUES ($1, $2, NULL, true, now(), NULL, 'REVOKED')
       ON CONFLICT (serial_number) DO UPDATE
         SET common_name = EXCLUDED.common_name,
             reason = NULL,
             active = true,
             lifecycle_status = 'REVOKED',
             revoked_at = now(),
             restored_at = NULL
       WHERE revoked_client_certificates.lifecycle_status <> 'REVOKED'`,
      [serialNumber, commonName],
    );
  } else if (action === 'suspend') {
    const suspended = await database.query(
      `INSERT INTO revoked_client_certificates (
         serial_number,
         common_name,
         reason,
         active,
         revoked_at,
         restored_at,
         lifecycle_status
       )
       VALUES ($1, $2, NULL, true, now(), NULL, 'SUSPENDED')
       ON CONFLICT (serial_number) DO UPDATE
         SET common_name = EXCLUDED.common_name,
             reason = NULL,
             active = true,
             lifecycle_status = 'SUSPENDED',
             revoked_at = now(),
             restored_at = NULL
       WHERE revoked_client_certificates.lifecycle_status <> 'REVOKED'`,
      [serialNumber, commonName],
    );

    if (suspended.rowCount === 0) {
      throw new Error('A permanently revoked certificate cannot be suspended.');
    }
  } else if (action === 'restore') {
    const restored = await database.query(
      `UPDATE revoked_client_certificates
          SET active = false,
              lifecycle_status = 'RESTORED',
              restored_at = now()
        WHERE serial_number = $1
          AND lifecycle_status = 'SUSPENDED'
          AND active = true`,
      [serialNumber],
    );

    if (restored.rowCount === 0) {
      throw new Error('Only a suspended certificate can be restored.');
    }
  }

  const status = await database.query(
    `SELECT active, lifecycle_status, revoked_at, restored_at
       FROM revoked_client_certificates
      WHERE serial_number = $1`,
    [serialNumber],
  );
  const record = status.rows[0];

  console.log(
    JSON.stringify(
      {
        commonName,
        serialNumber,
        status: record
          ? record.active
            ? record.lifecycle_status.toLowerCase()
            : 'restored'
          : 'trusted',
        revokedAt: record?.revoked_at ?? null,
        restoredAt: record?.restored_at ?? null,
      },
      null,
      2,
    ),
  );
} finally {
  await database.end();
}
