import { existsSync, readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const certificatePath = 'certs/unknown-user-cert.pem';
const keyPath = 'certs/unknown-user-key.pem';

for (const path of [certificatePath, keyPath]) {
  if (!existsSync(path)) {
    throw new Error(
      `Required test certificate is missing: ${path}. Run create-client-certificate.ps1 with -Username unknown-user -SkipPfx first.`,
    );
  }
}

const port = Number(process.env.PORT ?? 3000);

const response = await new Promise((resolve, reject) => {
  const request = https.request(
    {
      hostname: 'localhost',
      port,
      path: '/ldap/me',
      method: 'GET',
      ca: readFileSync(process.env.HTTPS_CA_PATH),
      cert: readFileSync(certificatePath),
      key: readFileSync(keyPath),
      rejectUnauthorized: true,
    },
    (incoming) => {
      let raw = '';

      incoming.setEncoding('utf8');
      incoming.on('data', (chunk) => {
        raw += chunk;
      });
      incoming.on('end', () => {
        resolve({
          status: incoming.statusCode,
          data: raw ? JSON.parse(raw) : null,
        });
      });
    },
  );

  request.on('error', reject);
  request.end();
});

if (response.status !== 401) {
  throw new Error(
    `Unknown LDAP identity was not rejected safely: ${JSON.stringify({
      status: response.status,
      error: response.data?.error,
      message: response.data?.message,
    })}`,
  );
}

console.log(
  JSON.stringify(
    {
      certificateIdentity: 'unknown-user',
      ldapIdentityExists: false,
      status: response.status,
      accessGranted: false,
    },
    null,
    2,
  ),
);
