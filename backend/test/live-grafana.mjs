import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const port = Number(process.env.PORT ?? 3000);
const certificateIdentity = process.env.GRAFANA_TEST_IDENTITY ?? 'petrov';

if (!/^[a-z0-9._-]{2,64}$/.test(certificateIdentity)) {
  throw new Error('GRAFANA_TEST_IDENTITY is invalid');
}

const tls = {
  hostname: 'localhost',
  port,
  ca: readFileSync(process.env.HTTPS_CA_PATH),
  cert: readFileSync(`certs/${certificateIdentity}-cert.pem`),
  key: readFileSync(`certs/${certificateIdentity}-key.pem`),
  rejectUnauthorized: true,
};

function request(path, method = 'GET', body) {
  return new Promise((resolve, reject) => {
    const requestBody = body ? JSON.stringify(body) : undefined;
    const req = https.request(
      {
        ...tls,
        path,
        method,
        headers: requestBody
          ? {
              'content-type': 'application/json',
              'content-length': Buffer.byteLength(requestBody),
            }
          : undefined,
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

          resolve({
            status: response.statusCode,
            headers: response.headers,
            data,
          });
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

const resources = await request('/resources');
assert(resources.status === 200, `GET /resources returned ${resources.status}`);
assert(
  Array.isArray(resources.data) &&
    resources.data.some((resource) => resource.code === 'grafana'),
  'Grafana is not visible. Check resource activation, grafana-users membership, IP and business hours.',
);

const access = await request('/access/request', 'POST', {
  resource: 'grafana',
  action: 'open_session',
});
assert(
  access.status === 201,
  `POST /access/request for grafana returned ${access.status}`,
);
assert(access.data?.allowed === true, 'OPA denied Grafana access');
assert(
  access.data?.session?.launchUrl === '/grafana/',
  'Grafana access did not return the protected proxy URL',
);
assert(
  !Object.hasOwn(access.data, 'secret'),
  'Access response exposed a secret',
);

const grafanaUser = await request('/grafana/api/user');
assert(
  grafanaUser.status === 200,
  `Proxied Grafana /api/user returned ${grafanaUser.status}`,
);
assert(
  typeof grafanaUser.data?.login === 'string',
  'Grafana did not return the authenticated broker account',
);
assert(
  !Object.hasOwn(grafanaUser.data, 'password'),
  'Grafana response unexpectedly contains a password field',
);

const close = await request(
  `/access/sessions/${encodeURIComponent(access.data.session.sessionId)}`,
  'DELETE',
);
assert(close.status === 204, `Grafana session close returned ${close.status}`);

const closed = await request('/grafana/api/user');
assert(
  closed.status === 404,
  `Closed Grafana session returned ${closed.status}`,
);

console.log(
  JSON.stringify(
    {
      identity: certificateIdentity,
      resource: 'grafana',
      brokerAccount: grafanaUser.data.login,
      sessionCreated: true,
      credentialsExposed: false,
      closedSessionStatus: closed.status,
    },
    null,
    2,
  ),
);
