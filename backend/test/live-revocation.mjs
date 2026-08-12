import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

import pg from 'pg';

process.loadEnvFile('.env');

const certificatePath = 'certs/petrov-cert.pem';
const keyPath = 'certs/petrov-key.pem';
const certificatePem = readFileSync(certificatePath);
const certificate = new X509Certificate(certificatePem);
const serialNumber = certificate.serialNumber
  .replaceAll(':', '')
  .trim()
  .toUpperCase();
const port = Number(process.env.PORT ?? 3000);

function requestIdentity() {
  return new Promise((resolve, reject) => {
    const request = https.request(
      {
        hostname: 'localhost',
        port,
        path: '/ldap/me',
        method: 'GET',
        ca: readFileSync(process.env.HTTPS_CA_PATH),
        cert: certificatePem,
        key: readFileSync(keyPath),
        rejectUnauthorized: true,
      },
      (response) => {
        let raw = '';

        response.setEncoding('utf8');
        response.on('data', (chunk) => {
          raw += chunk;
        });
        response.on('end', () => {
          resolve({
            status: response.statusCode,
            data: raw ? JSON.parse(raw) : null,
          });
        });
      },
    );

    request.on('error', reject);
    request.end();
  });
}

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
  const existing = await database.query(
    `SELECT active, lifecycle_status
       FROM revoked_client_certificates
      WHERE serial_number = $1`,
    [serialNumber],
  );

  if (existing.rows[0]?.active) {
    throw new Error(
      'Petrov certificate is already revoked. The live test preserved that state.',
    );
  }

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
     VALUES ($1, 'petrov', 'Automated security smoke test', true, now(), NULL, 'SUSPENDED')
     ON CONFLICT (serial_number) DO UPDATE
       SET common_name = EXCLUDED.common_name,
           reason = EXCLUDED.reason,
           active = true,
           lifecycle_status = 'SUSPENDED',
           revoked_at = now(),
           restored_at = NULL`,
    [serialNumber],
  );

  const revokedResponse = await requestIdentity();

  if (revokedResponse.status !== 401) {
    throw new Error(
      `Revoked certificate was not rejected: HTTP ${revokedResponse.status}`,
    );
  }

  await database.query(
    `UPDATE revoked_client_certificates
        SET active = false,
            lifecycle_status = 'RESTORED',
            restored_at = now()
      WHERE serial_number = $1`,
    [serialNumber],
  );

  const restoredResponse = await requestIdentity();

  if (
    restoredResponse.status !== 200 ||
    restoredResponse.data?.username !== 'petrov'
  ) {
    throw new Error(
      `Restored certificate did not regain access: HTTP ${restoredResponse.status}`,
    );
  }

  console.log(
    JSON.stringify(
      {
        username: 'petrov',
        revokedRequestStatus: revokedResponse.status,
        restoredRequestStatus: restoredResponse.status,
        finalCertificateStatus: 'restored',
      },
      null,
      2,
    ),
  );
} finally {
  await database.query(
    `UPDATE revoked_client_certificates
        SET active = false,
            lifecycle_status = 'RESTORED',
            restored_at = COALESCE(restored_at, now())
      WHERE serial_number = $1
        AND reason = 'Automated security smoke test'`,
    [serialNumber],
  );
  await database.end();
}
