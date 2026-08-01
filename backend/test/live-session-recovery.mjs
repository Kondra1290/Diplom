import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

import pg from 'pg';

process.loadEnvFile('.env');

const mode = process.argv[2];
const port = Number(process.env.PORT ?? 3000);
const tls = {
  hostname: 'localhost',
  port,
  ca: readFileSync(process.env.HTTPS_CA_PATH),
  cert: readFileSync('certs/petrov-cert.pem'),
  key: readFileSync('certs/petrov-key.pem'),
  rejectUnauthorized: true,
};

function request(path, method = 'GET', body) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const req = https.request(
      {
        ...tls,
        path,
        method,
        headers: payload
          ? {
              'content-type': 'application/json',
              'content-length': Buffer.byteLength(payload),
            }
          : undefined,
      },
      (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          const contentType = response.headers['content-type'] ?? '';
          resolve({
            status: response.statusCode,
            data:
              raw && contentType.includes('application/json')
                ? JSON.parse(raw)
                : raw,
          });
        });
      },
    );

    req.on('error', reject);

    if (payload) {
      req.write(payload);
    }

    req.end();
  });
}

if (mode === 'create') {
  const response = await request('/access/request', 'POST', {
    resource: 'test-app',
    action: 'open_session',
  });

  if (response.status !== 201 || !response.data.session?.sessionId) {
    throw new Error(
      `Could not create recovery session: HTTP ${response.status}`,
    );
  }

  console.log(
    JSON.stringify({
      correlationId: response.data.correlationId,
      sessionId: response.data.session.sessionId,
    }),
  );
} else if (mode === 'verify') {
  const correlationId = process.argv[3];
  const sessionId = process.argv[4];

  if (!correlationId || !sessionId) {
    throw new Error('verify requires correlationId and sessionId');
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
    const result = await database.query(
      `SELECT request.status,
              EXISTS (
                SELECT 1
                  FROM audit_logs log
                  JOIN audit_event_types event_type
                    ON event_type.id = log.event_type_id
                 WHERE log.correlation_id = request.correlation_id
                   AND event_type.code = 'SESSION_EXPIRED'
              ) AS has_recovery_audit
         FROM access_requests request
        WHERE request.correlation_id = $1`,
      [correlationId],
    );
    const row = result.rows[0];
    const oldSession = await request(
      `/access/sessions/${encodeURIComponent(sessionId)}/content`,
    );

    if (
      row?.status !== 'CLOSED' ||
      row?.has_recovery_audit !== true ||
      oldSession.status !== 404
    ) {
      throw new Error('Abandoned session recovery verification failed');
    }

    console.log(
      JSON.stringify(
        {
          requestStatus: row.status,
          recoveryAudit: 'SESSION_EXPIRED',
          oldSessionStatus: oldSession.status,
        },
        null,
        2,
      ),
    );
  } finally {
    await database.end();
  }
} else {
  throw new Error('Usage: node live-session-recovery.mjs create|verify');
}
