import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const port = Number(process.env.PORT ?? 3000);
const expectedTlsErrors = new Set([
  'ECONNRESET',
  'ERR_SSL_SSLV3_ALERT_HANDSHAKE_FAILURE',
  'ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED',
]);

const result = await new Promise((resolve) => {
  const request = https.request(
    {
      hostname: 'localhost',
      port,
      path: '/ldap/me',
      method: 'GET',
      ca: readFileSync(process.env.HTTPS_CA_PATH),
      rejectUnauthorized: true,
      timeout: 5000,
    },
    (response) => {
      response.resume();
      resolve({
        certificateRequired: false,
        status: response.statusCode,
      });
    },
  );

  request.on('timeout', () => {
    request.destroy(
      Object.assign(new Error('TLS request timed out'), { code: 'ETIMEDOUT' }),
    );
  });
  request.on('error', (error) => {
    const isCertificateHandshakeRejection =
      error.code === 'EPROTO' &&
      /(?:tls alert handshake failure|alert certificate required)/i.test(
        String(error.message),
      );

    resolve({
      certificateRequired:
        expectedTlsErrors.has(error.code) || isCertificateHandshakeRejection,
      tlsErrorCode: error.code,
    });
  });
  request.end();
});

if (!result.certificateRequired) {
  throw new Error(
    `Backend accepted a request without a client certificate or was unavailable: ${JSON.stringify(result)}`,
  );
}

console.log(JSON.stringify(result, null, 2));
