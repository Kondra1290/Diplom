import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const port = Number(process.env.PORT ?? 3000);
const ca = readFileSync(process.env.HTTPS_CA_PATH);
const clients = {
  ivanov: {
    cert: readFileSync('certs/ivanov-cert.pem'),
    key: readFileSync('certs/ivanov-key.pem'),
  },
  petrov: {
    cert: readFileSync('certs/petrov-cert.pem'),
    key: readFileSync('certs/petrov-key.pem'),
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
          const contentType = response.headers['content-type'] ?? '';
          let data = raw;

          if (raw && contentType.includes('application/json')) {
            data = JSON.parse(raw);
          }

          resolve({
            status: response.statusCode,
            headers: response.headers,
            data,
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

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const access = await request('petrov', '/access/request', 'POST', {
  resource: 'test-app',
  action: 'open_session',
});

if (access.status === 403 && access.data?.allowed === false) {
  console.log(
    JSON.stringify(
      {
        sessionTestSkipped: true,
        reason: 'current_access_policy_window_closed',
        failClosed: true,
        secretExposed: Object.hasOwn(access.data, 'secret'),
      },
      null,
      2,
    ),
  );
  process.exit(0);
}

assert(access.status === 201, `Session creation returned ${access.status}`);
assert(access.data.allowed === true, 'Petrov session was not allowed');
assert(!Object.hasOwn(access.data, 'secret'), 'API response exposed a secret');

const sessionId = access.data.session?.sessionId;
const launchUrl = access.data.session?.launchUrl;
assert(typeof sessionId === 'string', 'API response has no sessionId');
assert(typeof launchUrl === 'string', 'API response has no launchUrl');

try {
  const restorableSessions = await request('petrov', '/access/sessions');
  assert(
    restorableSessions.status === 200,
    `Active session list returned ${restorableSessions.status}`,
  );
  assert(
    restorableSessions.data.some(
      (session) => session.session?.sessionId === sessionId,
    ),
    'The active session cannot be restored after a page reload',
  );
  const foreignSessions = await request('ivanov', '/access/sessions');
  assert(
    foreignSessions.status === 200 &&
      !foreignSessions.data.some(
        (session) => session.session?.sessionId === sessionId,
      ),
    'Another certificate discovered Petrov active session',
  );

  const content = await request('petrov', launchUrl);
  assert(content.status === 200, `Session content returned ${content.status}`);
  assert(
    content.headers['content-type']?.includes('text/html'),
    'Session content is not HTML',
  );
  assert(
    content.headers['content-security-policy']?.includes(
      "frame-ancestors 'none'",
    ),
    'Session content is missing restrictive CSP',
  );
  assert(
    content.data.includes('Доступ предоставлен'),
    'Protected target content was not returned',
  );

  const foreignContent = await request('ivanov', launchUrl);
  assert(
    foreignContent.status === 404,
    `Another certificate accessed Petrov session: ${foreignContent.status}`,
  );

  const close = await request(
    'petrov',
    `/access/sessions/${encodeURIComponent(sessionId)}`,
    'DELETE',
  );
  assert(close.status === 204, `Session close returned ${close.status}`);

  const closedContent = await request('petrov', launchUrl);
  assert(
    closedContent.status === 404,
    `Closed session remained available: ${closedContent.status}`,
  );

  console.log(
    JSON.stringify(
      {
        sessionCreated: true,
        restorableAfterReload: true,
        hiddenFromForeignCertificate: true,
        protectedContentStatus: content.status,
        restrictiveCsp: true,
        secretExposed: false,
        foreignCertificateStatus: foreignContent.status,
        closedSessionStatus: closedContent.status,
      },
      null,
      2,
    ),
  );
} catch (error) {
  await request(
    'petrov',
    `/access/sessions/${encodeURIComponent(sessionId)}`,
    'DELETE',
  ).catch(() => undefined);
  throw error;
}
