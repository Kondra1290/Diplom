import { existsSync, readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const port = Number(process.env.PORT ?? 3000);
const ca = readFileSync(process.env.HTTPS_CA_PATH);
const administrator = process.env.SYSTEM_ADMIN_TEST_USERNAME ?? 'admin1';
const certificateFiles = {
  admin: {
    cert: `certs/${administrator}-cert.pem`,
    key: `certs/${administrator}-key.pem`,
  },
  petrov: {
    cert: 'certs/petrov-cert.pem',
    key: 'certs/petrov-key.pem',
  },
};

for (const files of Object.values(certificateFiles)) {
  if (!existsSync(files.cert) || !existsSync(files.key)) {
    throw new Error(`Required live-test certificate is missing: ${files.cert}`);
  }
}

function request(actor, path, method = 'GET', body) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const files = certificateFiles[actor];
    const req = https.request(
      {
        hostname: 'localhost',
        port,
        path,
        method,
        ca,
        cert: readFileSync(files.cert),
        key: readFileSync(files.key),
        rejectUnauthorized: true,
        headers:
          payload === undefined
            ? undefined
            : {
                'content-type': 'application/json',
                'content-length': Buffer.byteLength(payload),
              },
      },
      (response) => {
        const chunks = [];
        response.on('data', (chunk) => chunks.push(chunk));
        response.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let data = raw;

          if (raw) {
            try {
              data = JSON.parse(raw);
            } catch {
              // A proxied resource can return HTML or another non-JSON body.
            }
          }

          resolve({ status: response.statusCode, data });
        });
      },
    );

    req.once('error', reject);
    req.end(payload);
  });
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const resources = await request('admin', '/admin/resources');
assert(resources.status === 200, `Resource list returned ${resources.status}`);
const grafana = resources.data.find((item) => item.code === 'grafana');
assert(grafana, 'Grafana resource is missing from the administrative catalog');
const originallyActive = grafana.active;
let sessionId;

try {
  if (!originallyActive) {
    const enabled = await request(
      'admin',
      '/admin/resources/grafana',
      'PATCH',
      { active: true },
    );
    assert(enabled.status === 200, `Grafana enable returned ${enabled.status}`);
  }

  const access = await request('petrov', '/access/request', 'POST', {
    resource: 'grafana',
    action: 'open_session',
  });
  assert(access.status === 201, `Grafana access returned ${access.status}`);
  sessionId = access.data?.session?.sessionId;
  assert(typeof sessionId === 'string', 'Grafana access created no session');

  const disabled = await request('admin', '/admin/resources/grafana', 'PATCH', {
    active: false,
  });
  assert(
    disabled.status === 200,
    `Grafana disable returned ${disabled.status}`,
  );

  const existingSession = await request('petrov', '/grafana/api/health');
  assert(
    existingSession.status === 403 || existingSession.status === 404,
    `Existing Grafana session remained usable with HTTP ${existingSession.status}`,
  );

  const newAccess = await request('petrov', '/access/request', 'POST', {
    resource: 'grafana',
    action: 'open_session',
  });
  assert(
    newAccess.status === 403 || newAccess.status === 404,
    `Disabled Grafana accepted a new access request with HTTP ${newAccess.status}`,
  );

  const catalog = await request('petrov', '/resources');
  assert(catalog.status === 200, `Petrov catalog returned ${catalog.status}`);
  assert(
    !catalog.data.some((item) => item.code === 'grafana'),
    'Disabled Grafana remained in the Petrov catalog',
  );

  process.stdout.write(
    `${JSON.stringify(
      {
        originallyActive,
        sessionCreatedBeforeDisable: true,
        existingSessionAfterDisableStatus: existingSession.status,
        newAccessAfterDisableStatus: newAccess.status,
        hiddenFromCatalog: true,
      },
      null,
      2,
    )}\n`,
  );
} finally {
  if (sessionId) {
    await request(
      'petrov',
      `/access/sessions/${encodeURIComponent(sessionId)}`,
      'DELETE',
    ).catch(() => undefined);
  }

  await request('admin', '/admin/resources/grafana', 'PATCH', {
    active: originallyActive,
  }).catch(() => undefined);
}
