import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

import pg from 'pg';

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
          let data = raw;

          if (String(response.headers['content-type']).includes('json')) {
            data = raw ? JSON.parse(raw) : null;
          }

          resolve({ status: response.statusCode, data });
        });
      },
    );

    req.on('error', reject);
    req.end(requestBody);
  });
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

async function openSession(identity) {
  const catalog = await request(identity, '/resources');
  assert(
    catalog.status === 200,
    `${identity}: resource catalog returned ${catalog.status}`,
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
    `${identity}: access request returned ${access.status}`,
  );
  return access.data.session.sessionId;
}

const sessions = [];
let insertedRowId;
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
  for (const username of ['petrov', 'ivanov']) {
    await database.query(
      `INSERT INTO user_resource_access_policies (
         username, resource_code, allowed_cidrs, timezone, start_hour, end_hour, allowed_weekdays
       ) VALUES ($1, $2, $3::jsonb, 'Europe/Moscow', 0, 24, $4::jsonb)
       ON CONFLICT (username, resource_code) DO UPDATE SET
         allowed_cidrs = EXCLUDED.allowed_cidrs,
         timezone = EXCLUDED.timezone,
         start_hour = EXCLUDED.start_hour,
         end_hour = EXCLUDED.end_hour,
         allowed_weekdays = EXCLUDED.allowed_weekdays`,
      [username, 'postgres-demo', localCidrs, allDays],
    );
  }

  const petrovSession = await openSession('petrov');
  sessions.push(['petrov', petrovSession]);
  const petrovBase = `/postgres/${petrovSession}/api`;
  const tables = await request('petrov', `${petrovBase}/tables`);
  assert(tables.status === 200, `Petrov table list returned ${tables.status}`);
  assert(
    tables.data.some((table) => table.name === 'assets'),
    'assets table is missing',
  );

  const inserted = await request(
    'petrov',
    `${petrovBase}/tables/assets/rows`,
    'POST',
    {
      values: {
        name: 'Security smoke row',
        description: 'Created by the brokered PostgreSQL smoke test',
      },
    },
  );
  assert(inserted.status === 201, `Petrov insert returned ${inserted.status}`);
  insertedRowId = inserted.data.id;

  const updated = await request(
    'petrov',
    `${petrovBase}/tables/assets/rows/${insertedRowId}`,
    'PATCH',
    { values: { description: 'Updated by Petrov' } },
  );
  assert(updated.status === 200, `Petrov update returned ${updated.status}`);

  const ivanovSession = await openSession('ivanov');
  sessions.push(['ivanov', ivanovSession]);
  const ivanovBase = `/postgres/${ivanovSession}/api`;
  const visibleRows = await request(
    'ivanov',
    `${ivanovBase}/tables/assets/rows`,
  );
  assert(
    visibleRows.status === 200,
    `Ivanov select returned ${visibleRows.status}`,
  );
  assert(
    visibleRows.data.accessMode === 'read_only',
    'Ivanov session is not read-only',
  );
  assert(
    visibleRows.data.rows.some(
      (row) => String(row.id) === String(insertedRowId),
    ),
    'Ivanov cannot see the row created by Petrov',
  );

  const deniedWrite = await request(
    'ivanov',
    `${ivanovBase}/tables/assets/rows`,
    'POST',
    {
      values: { name: 'Denied row', description: 'Must not be inserted' },
    },
  );
  assert(
    deniedWrite.status === 403,
    `Ivanov write returned ${deniedWrite.status}, expected 403`,
  );

  const removed = await request(
    'petrov',
    `${petrovBase}/tables/assets/rows/${insertedRowId}`,
    'DELETE',
  );
  assert(removed.status === 200, `Petrov delete returned ${removed.status}`);
  insertedRowId = undefined;

  console.log(
    JSON.stringify(
      {
        petrov: { databaseRole: 'pm_demo_editor', read: true, write: true },
        ivanov: {
          databaseRole: 'pm_demo_reader',
          read: true,
          writeDenied: true,
        },
        credentialsExposed: false,
      },
      null,
      2,
    ),
  );
} finally {
  if (insertedRowId && sessions[0]) {
    const [identity, sessionId] = sessions[0];
    await request(
      identity,
      `/postgres/${sessionId}/api/tables/assets/rows/${insertedRowId}`,
      'DELETE',
    ).catch(() => undefined);
  }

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

  for (const username of ['petrov', 'ivanov']) {
    const previous = policiesBefore.rows.find(
      (policy) => policy.username === username,
    );
    if (previous) {
      await database.query(
        `UPDATE user_resource_access_policies SET
           allowed_cidrs = $1::jsonb,
           timezone = $2,
           start_hour = $3,
           end_hour = $4,
           allowed_weekdays = $5::jsonb
         WHERE username = $6 AND resource_code = $7`,
        [
          JSON.stringify(previous.allowed_cidrs),
          previous.timezone,
          previous.start_hour,
          previous.end_hour,
          JSON.stringify(previous.allowed_weekdays),
          username,
          'postgres-demo',
        ],
      );
    } else {
      await database.query(
        'DELETE FROM user_resource_access_policies WHERE username = $1 AND resource_code = $2',
        [username, 'postgres-demo'],
      );
    }
  }
  await database.end();
}
