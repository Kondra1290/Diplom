import { X509Certificate } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import process from 'node:process';

import pg from 'pg';

process.loadEnvFile('.env');

const [action, certificatePath, ...reasonParts] = process.argv.slice(2);
const supportedActions = new Set(['revoke', 'restore', 'status']);

if (!supportedActions.has(action) || !certificatePath) {
  throw new Error(
    'Usage: node ./scripts/manage-client-certificate.mjs <revoke|restore|status> <certificate.pem> [reason]',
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
const reason = reasonParts.join(' ').trim();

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
    if (!reason) {
      throw new Error('A revocation reason is required.');
    }

    await database.query(
      `INSERT INTO revoked_client_certificates (
         serial_number,
         common_name,
         reason,
         active,
         revoked_at,
         restored_at
       )
       VALUES ($1, $2, $3, true, now(), NULL)
       ON CONFLICT (serial_number) DO UPDATE
         SET common_name = EXCLUDED.common_name,
             reason = EXCLUDED.reason,
             active = true,
             revoked_at = now(),
             restored_at = NULL`,
      [serialNumber, commonName, reason],
    );
  } else if (action === 'restore') {
    const restored = await database.query(
      `UPDATE revoked_client_certificates
          SET active = false,
              restored_at = now()
        WHERE serial_number = $1`,
      [serialNumber],
    );

    if (restored.rowCount === 0) {
      throw new Error('The certificate has no revocation history.');
    }
  }

  const status = await database.query(
    `SELECT active, reason, revoked_at, restored_at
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
        status: record ? (record.active ? 'revoked' : 'restored') : 'trusted',
        reason: record?.reason ?? null,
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
