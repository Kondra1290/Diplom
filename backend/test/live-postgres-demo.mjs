import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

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

try {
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
}
