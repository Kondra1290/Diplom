import { readFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';

process.loadEnvFile('.env');

function request(module, options, body) {
  return new Promise((resolve, reject) => {
    const outgoing = module.request(options, (incoming) => {
      const chunks = [];
      incoming.on('data', (chunk) => chunks.push(chunk));
      incoming.on('end', () =>
        resolve({
          status: incoming.statusCode,
          headers: incoming.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        }),
      );
    });
    outgoing.once('error', reject);
    if (body) outgoing.write(body);
    outgoing.end();
  });
}

async function beginLogin() {
  const response = await request(http, {
    hostname: '127.0.0.1',
    port: 3546,
    path: '/device-auth/start',
    method: 'GET',
  });
  const csrfToken = /name="csrfToken" value="([A-Za-z0-9_-]{43})"/.exec(
    response.body,
  )?.[1];
  const certificates = [
    ...response.body.matchAll(
      /name="thumbprint" value="([0-9A-F]+)"[^>]*>\s*<strong>([^<]+)<\/strong>/g,
    ),
  ];
  const petrov = certificates.find(
    (match) => match[2].trim().toLowerCase() === 'user: petrov',
  );
  if (response.status !== 200 || !csrfToken || !petrov) {
    throw new Error(`Local agent selector returned HTTP ${response.status}`);
  }
  return { csrfToken, thumbprint: petrov[1] };
}

async function selectCertificate(selection) {
  const form = new URLSearchParams(selection).toString();
  const response = await request(
    http,
    {
      hostname: '127.0.0.1',
    port: 3546,
      path: '/device-auth/complete',
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(form),
        // The application and the loopback agent are intentionally different
        // origins. A valid single-use token must permit this browser handoff.
        Origin: 'https://diplom.demo.test:5173',
        'Sec-Fetch-Site': 'cross-site',
      },
    },
    form,
  );
  const action = /action="([^"]+)"/.exec(response.body)?.[1];
  const sessionToken = /name="sessionToken" value="([^"]+)"/.exec(
    response.body,
  )?.[1];
  if (response.status !== 200 || !action || !sessionToken) {
    throw new Error(
      `Local agent authentication returned HTTP ${response.status}`,
    );
  }
  return { action: new URL(action), sessionToken };
}

const first = await beginLogin();
const second = await beginLogin();
if (first.csrfToken === second.csrfToken) {
  throw new Error('Consecutive logins reused the same local-agent request');
}

const handoff = await selectCertificate(second);
const form = new URLSearchParams({
  sessionToken: handoff.sessionToken,
}).toString();
const tls = {
  hostname: handoff.action.hostname,
  port: Number(handoff.action.port),
  ca: readFileSync(process.env.HTTPS_CA_PATH),
};
const login = await request(
  https,
  {
    ...tls,
    path: handoff.action.pathname,
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Content-Length': Buffer.byteLength(form),
    },
  },
  form,
);
const cookies = (login.headers['set-cookie'] ?? [])
  .map((value) => value.split(';')[0])
  .join('; ');
if (login.status !== 303 || !login.headers.location || !cookies) {
  throw new Error(`Browser session handoff returned HTTP ${login.status}`);
}

const consolePage = await request(https, {
  ...tls,
  path: login.headers.location,
  method: 'GET',
  headers: { Cookie: cookies },
});
if (consolePage.status !== 200) {
  throw new Error(`Authenticated console returned HTTP ${consolePage.status}`);
}

console.log(
  JSON.stringify(
    {
      distinctAgentRequests: true,
      agentCertificateSelection: true,
      browserClientCertificateUsed: false,
      loginStatus: login.status,
      consoleStatus: consolePage.status,
      sessionCookieIssued: true,
    },
    null,
    2,
  ),
);
