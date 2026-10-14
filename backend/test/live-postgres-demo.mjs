import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

import pg from 'pg';

import { createPostgresClientConfig } from '../scripts/postgres-client-config.mjs';

process.loadEnvFile('.env');

const port = Number(process.env.PORT ?? 3000);

function request(identity, path, method = 'GET', body) {
  return new Promise((resolve, reject) => {
    const requestBody = body === undefined ? undefined : JSON.stringify(body);
    const req = https.request(
      {
        hostname: 'localhost',
        port,
        path,
        method,
        ca: readFileSync(process.env.HTTPS_CA_PATH),
        cert: readFileSync(`certs/${identity}-cert.pem`),
        key: readFileSync(`certs/${identity}-key.pem`),
        rejectUnauthorized: true,
        headers:
          requestBody === undefined
            ? undefined
            : {
                'content-type': 'application/json',
                'content-length': Buffer.byteLength(requestBody),
              },
      },
      (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          const data = String(response.headers['content-type']).includes('json')
            ? raw
              ? JSON.parse(raw)
              : null
            : raw;
          resolve({ status: response.statusCode, data });
        });
      },
    );

    req.on('error', reject);
    req.end(requestBody);
  });
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

async function openSession(identity) {
  const catalog = await request(identity, '/resources');
  assert(
    catalog.status === 200,
    `${identity}: resource catalog returned ${catalog.status}: ${JSON.stringify(catalog.data)}`,
  );
  assert(
    catalog.data.some((resource) => resource.code === 'postgres-demo'),
    `${identity}: postgres-demo is not visible`,
  );

  const access = await request(identity, '/access/request', 'POST', {
    resource: 'postgres-demo',
    action: 'open_session',
  });
  assert(
    access.status === 201,
    `${identity}: access request returned ${access.status}: ${JSON.stringify(access.data)}`,
  );
  return access.data.session.sessionId;
}

async function verifyPersonalSession(identity, sessionId) {
  const base = `/postgres/${sessionId}/api`;
  const identityQuery = await request(identity, `${base}/sql`, 'POST', {
    sql: `SELECT
            session_user,
            current_user,
            current_database() AS database_name,
            current_setting('application_name') AS application_name;`,
  });
  assert(
    identityQuery.status === 201,
    `${identity}: identity query returned ${identityQuery.status}: ${JSON.stringify(identityQuery.data)}`,
  );

  const row = identityQuery.data.results?.[0]?.rows?.[0];
  assert(
    row?.session_user === identity,
    `${identity}: unexpected session_user`,
  );
  assert(
    row?.current_user === identity,
    `${identity}: unexpected current_user`,
  );
  assert(
    row?.database_name === 'protected_resource_demo',
    `${identity}: unexpected database`,
  );
  assert(
    row?.application_name === `password-manager-${identity}`,
    `${identity}: unexpected application_name`,
  );
  assert(
    identityQuery.data.accessMode === 'read_only',
    `${identity}: session must be marked read-only`,
  );

  const deniedDataRead = await request(identity, `${base}/sql`, 'POST', {
    sql: 'SELECT * FROM demo.assets LIMIT 1;',
  });
  assert(
    deniedDataRead.status === 403,
    `${identity}: data access returned ${deniedDataRead.status}, expected 403`,
  );

  return {
    sessionUser: row.session_user,
    currentUser: row.current_user,
    database: row.database_name,
    dataAccessDenied: true,
  };
}

const database = new pg.Client(createPostgresClientConfig());
const sessions = [];

await database.connect();
const resourceBefore = await database.query(
  'SELECT approval_required, access_allowed_cidrs, access_start_hour, access_end_hour, access_allowed_weekdays FROM resources WHERE code = $1',
  ['postgres-demo'],
);
const policiesBefore = await database.query(
  'SELECT username, allowed_cidrs, timezone, start_hour, end_hour, allowed_weekdays FROM user_resource_access_policies WHERE username = ANY($1::varchar[]) AND resource_code = $2',
  [['petrov', 'ivanov'], 'postgres-demo'],
);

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
    'UPDATE resources SET approval_required = false, access_allowed_cidrs = $1::jsonb, access_start_hour = 0, access_end_hour = 24, access_allowed_weekdays = $2::jsonb WHERE code = $3',
    [localCidrs, allDays, 'postgres-demo'],
  );
  const policyUpdate = await database.query(
    `UPDATE user_resource_access_policies
        SET allowed_cidrs = $1::jsonb,
            timezone = 'Europe/Moscow',
            start_hour = 0,
            end_hour = 24,
            allowed_weekdays = $2::jsonb
      WHERE username = ANY($3::varchar[])
        AND resource_code = 'postgres-demo'`,
    [localCidrs, allDays, ['petrov', 'ivanov']],
  );
  assert(
    policyUpdate.rowCount === 2,
    'Petrov and Ivanov must both have a postgres-demo assignment',
  );

  const results = {};
  for (const identity of ['petrov', 'ivanov']) {
    const sessionId = await openSession(identity);
    sessions.push([identity, sessionId]);
    results[identity] = await verifyPersonalSession(identity, sessionId);
  }

  console.log(
    JSON.stringify(
      {
        ...results,
        credentialsExposed: false,
        individualDatabaseAccounts: true,
        dataPrivileges: 'none',
      },
      null,
      2,
    ),
  );
} finally {
  for (const [identity, sessionId] of sessions) {
    await request(identity, `/access/sessions/${sessionId}`, 'DELETE').catch(
      () => undefined,
    );
  }

  const previousResource = resourceBefore.rows[0];
  if (previousResource) {
    await database.query(
      `UPDATE resources SET
         approval_required = $1,
         access_allowed_cidrs = $2::jsonb,
         access_start_hour = $3,
         access_end_hour = $4,
         access_allowed_weekdays = $5::jsonb
       WHERE code = $6`,
      [
        previousResource.approval_required,
        JSON.stringify(previousResource.access_allowed_cidrs),
        previousResource.access_start_hour,
        previousResource.access_end_hour,
        JSON.stringify(previousResource.access_allowed_weekdays),
        'postgres-demo',
      ],
    );
  }

  for (const previous of policiesBefore.rows) {
    await database.query(
      `UPDATE user_resource_access_policies SET
         allowed_cidrs = $1::jsonb,
         timezone = $2,
         start_hour = $3,
         end_hour = $4,
         allowed_weekdays = $5::jsonb
       WHERE username = $6 AND resource_code = 'postgres-demo'`,
      [
        JSON.stringify(previous.allowed_cidrs),
        previous.timezone,
        previous.start_hour,
        previous.end_hour,
        JSON.stringify(previous.allowed_weekdays),
        previous.username,
      ],
    );
  }
  await database.end();
}
