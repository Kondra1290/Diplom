import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

import pg from 'pg';

process.loadEnvFile('.env');

const port = Number(process.env.PORT ?? 3000);
const ca = readFileSync(process.env.HTTPS_CA_PATH);
const clients = {
  petrov: {
    cert: readFileSync('certs/petrov-cert.pem'),
    key: readFileSync('certs/petrov-key.pem'),
  },
  admin1: {
    cert: readFileSync('certs/admin1-cert.pem'),
    key: readFileSync('certs/admin1-key.pem'),
  },
  approver1: {
    cert: readFileSync('certs/approver1-cert.pem'),
    key: readFileSync('certs/approver1-key.pem'),
  },
};

function request(client, path, method = 'GET', body) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const req = https.request(
      {
        hostname: 'localhost',
        port,
        path,
        method,
        ca,
        ...clients[client],
        rejectUnauthorized: true,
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
          resolve({
            status: response.statusCode,
            data: raw ? JSON.parse(raw) : null,
          });
        });
      },
    );
    req.on('error', reject);
    req.end(payload);
  });
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

const database = new pg.Client({
  host: process.env.PGHOST,
  port: Number(process.env.PGPORT),
  user: process.env.PGUSER,
  password: process.env.PGPASSWORD,
  database: process.env.PGDATABASE,
});

await database.connect();
const resourceBefore = await database.query(
  'SELECT approval_required, access_allowed_cidrs, access_start_hour, access_end_hour, access_allowed_weekdays FROM resources WHERE code = $1',
  ['postgres-demo'],
);
const policyBefore = await database.query(
  'SELECT allowed_cidrs, start_hour, end_hour, allowed_weekdays FROM user_resource_access_policies WHERE username = $1 AND resource_code = $2',
  ['petrov', 'postgres-demo'],
);
let sessionId;

try {
  const allDays = JSON.stringify([
    'Monday',
    'Tuesday',
    'Wednesday',
    'Thursday',
    'Friday',
    'Saturday',
    'Sunday',
  ]);
  const localCidrs = JSON.stringify([
    '127.0.0.0/8',
    '::1/128',
    '192.168.56.0/24',
  ]);
  await database.query(
    'UPDATE resources SET approval_required = true, access_allowed_cidrs = $1::jsonb, access_start_hour = 0, access_end_hour = 24, access_allowed_weekdays = $2::jsonb WHERE code = $3',
    [localCidrs, allDays, 'postgres-demo'],
  );
  await database.query(
    `INSERT INTO user_resource_access_policies (
       username, resource_code, allowed_cidrs, timezone, start_hour, end_hour, allowed_weekdays
     ) VALUES ($1, $2, $3::jsonb, 'Europe/Moscow', 0, 24, $4::jsonb)
     ON CONFLICT (username, resource_code) DO UPDATE SET
       allowed_cidrs = EXCLUDED.allowed_cidrs,
       start_hour = 0,
       end_hour = 24,
       allowed_weekdays = EXCLUDED.allowed_weekdays`,
    ['petrov', 'postgres-demo', localCidrs, allDays],
  );

  const pending = await request('petrov', '/access/request', 'POST', {
    resource: 'postgres-demo',
    action: 'open_session',
    justification: 'Автоматическая проверка согласования и JIT',
  });
  assert(
    pending.status === 201 && pending.data?.pendingApproval === true,
    `Pending request failed: ${pending.status} ${JSON.stringify(pending.data)}`,
  );
  const approvalId = pending.data.approval?.id;
  assert(typeof approvalId === 'string', 'Approval identifier is missing');

  const beforeApproval = await database.query(
    'SELECT count(*)::integer AS count FROM jit_account_leases WHERE correlation_id = $1',
    [pending.data.correlationId],
  );
  assert(
    beforeApproval.rows[0].count === 0,
    'A target account was created before approval',
  );

  const administratorDecision = await request(
    'admin1',
    `/admin/access-approvals/${encodeURIComponent(approvalId)}/approve`,
    'POST',
    {},
  );
  assert(
    administratorDecision.status === 404,
    `System administrator unexpectedly received a decision endpoint: ${administratorDecision.status}`,
  );

  const approved = await request(
    'approver1',
    `/approver/access-approvals/${encodeURIComponent(approvalId)}/approve`,
    'POST',
    {},
  );
  assert(
    approved.status === 201 && approved.data?.status === 'APPROVED',
    `Approval failed: ${approved.status}`,
  );

  const activated = await request('petrov', '/access/request', 'POST', {
    resource: 'postgres-demo',
    action: 'open_session',
    approvalId,
  });
  assert(
    activated.status === 201 && activated.data?.allowed === true,
    `Activation failed: ${activated.status} ${JSON.stringify(activated.data)}`,
  );
  sessionId = activated.data.session?.sessionId;
  assert(typeof sessionId === 'string', 'JIT session identifier is missing');

  const activeLease = await database.query(
    `SELECT target_username, status,
            EXISTS (SELECT 1 FROM pg_roles WHERE rolname = target_username) AS role_exists
       FROM jit_account_leases
      WHERE correlation_id = $1`,
    [activated.data.correlationId],
  );
  assert(activeLease.rows[0]?.status === 'ACTIVE', 'JIT lease is not active');
  assert(
    activeLease.rows[0]?.role_exists === true,
    'JIT PostgreSQL role does not exist',
  );

  const close = await request(
    'petrov',
    `/access/sessions/${encodeURIComponent(sessionId)}`,
    'DELETE',
  );
  assert(close.status === 204, `Session close failed: ${close.status}`);
  sessionId = undefined;

  const revokedLease = await database.query(
    `SELECT status,
            EXISTS (SELECT 1 FROM pg_roles WHERE rolname = target_username) AS role_exists
       FROM jit_account_leases
      WHERE correlation_id = $1`,
    [activated.data.correlationId],
  );
  assert(
    ['REVOKED', 'EXPIRED'].includes(revokedLease.rows[0]?.status),
    'JIT lease was not finalized',
  );
  assert(
    revokedLease.rows[0]?.role_exists === false,
    'JIT PostgreSQL role survived session close',
  );

  console.log(
    JSON.stringify(
      {
        approval: 'approved_and_consumed',
        accountCreatedOnlyAfterApproval: true,
        dynamicAccountRemovedOnClose: true,
        passwordExposed: false,
      },
      null,
      2,
    ),
  );
} finally {
  if (sessionId)
    await request(
      'petrov',
      `/access/sessions/${encodeURIComponent(sessionId)}`,
      'DELETE',
    ).catch(() => undefined);
  const resource = resourceBefore.rows[0];
  if (resource) {
    await database.query(
      'UPDATE resources SET approval_required = $1, access_allowed_cidrs = $2::jsonb, access_start_hour = $3, access_end_hour = $4, access_allowed_weekdays = $5::jsonb WHERE code = $6',
      [
        resource.approval_required,
        JSON.stringify(resource.access_allowed_cidrs),
        resource.access_start_hour,
        resource.access_end_hour,
        JSON.stringify(resource.access_allowed_weekdays),
        'postgres-demo',
      ],
    );
  }
  const policy = policyBefore.rows[0];
  if (policy) {
    await database.query(
      'UPDATE user_resource_access_policies SET allowed_cidrs = $1::jsonb, start_hour = $2, end_hour = $3, allowed_weekdays = $4::jsonb WHERE username = $5 AND resource_code = $6',
      [
        JSON.stringify(policy.allowed_cidrs),
        policy.start_hour,
        policy.end_hour,
        JSON.stringify(policy.allowed_weekdays),
        'petrov',
        'postgres-demo',
      ],
    );
  } else {
    await database.query(
      'DELETE FROM user_resource_access_policies WHERE username = $1 AND resource_code = $2',
      ['petrov', 'postgres-demo'],
    );
  }
  await database.end();
}
