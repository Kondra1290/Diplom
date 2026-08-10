import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const port = Number(process.env.PORT ?? 3000);
const tls = {
  hostname: 'localhost',
  port,
  ca: readFileSync(process.env.HTTPS_CA_PATH),
  cert: readFileSync('certs/petrov-cert.pem'),
  key: readFileSync('certs/petrov-key.pem'),
  rejectUnauthorized: true,
};

function request(origin) {
  return new Promise((resolve, reject) => {
    const outgoing = https.request(
      {
        ...tls,
        path: '/ldap/me',
        method: 'GET',
        headers: { Origin: origin },
      },
      (incoming) => {
        const chunks = [];
        incoming.on('data', (chunk) => chunks.push(chunk));
        incoming.on('end', () => {
          resolve({
            status: incoming.statusCode,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );

    outgoing.once('error', reject);
    outgoing.end();
  });
}

const allowedOrigin = (
  process.env.FRONTEND_ORIGINS ?? 'https://localhost:5173'
)
  .split(',')
  .map((value) => value.trim())
  .find(Boolean);

if (!allowedOrigin) {
  throw new Error('FRONTEND_ORIGINS contains no allowed origin');
}

const allowed = await request(allowedOrigin);
const denied = await request('https://attacker.example');

if (allowed.status !== 200) {
  throw new Error(`Configured browser origin returned HTTP ${allowed.status}`);
}

if (denied.status !== 403) {
  throw new Error(`Untrusted browser origin returned HTTP ${denied.status}`);
}

console.log(
  JSON.stringify(
    {
      allowedOriginStatus: allowed.status,
      untrustedOriginStatus: denied.status,
      untrustedOriginBlocked: true,
    },
    null,
    2,
  ),
);
