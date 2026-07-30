import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const port = Number(process.env.PORT ?? 3000);
const ca = readFileSync(process.env.HTTPS_CA_PATH);
const certificates = {
  ivanov: {
    cert: readFileSync('certs/ivanov-cert.pem'),
    key: readFileSync('certs/ivanov-key.pem'),
  },
  petrov: {
    cert: readFileSync('certs/petrov-cert.pem'),
    key: readFileSync('certs/petrov-key.pem'),
  },
};

function request(username, path, method = 'GET', body) {
  return new Promise((resolve, reject) => {
    const requestBody = body ? JSON.stringify(body) : undefined;
    const request = https.request(
      {
        hostname: 'localhost',
        port,
        path,
        method,
        ca,
        ...certificates[username],
        rejectUnauthorized: true,
        headers: requestBody
          ? {
              'content-type': 'application/json',
              'content-length': Buffer.byteLength(requestBody),
            }
          : undefined,
      },
      (response) => {
        let raw = '';

        response.setEncoding('utf8');
        response.on('data', (chunk) => {
          raw += chunk;
        });
        response.on('end', () => {
          resolve({
            status: response.statusCode,
            data: raw ? JSON.parse(raw) : null,
          });
        });
      },
    );

    request.once('error', reject);
    request.end(requestBody);
  });
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

const petrovCertificatePem = certificates.petrov.cert.toString('utf8');
const ivanovCertificatePem = certificates.ivanov.cert.toString('utf8');
let petrovWasRevoked = false;

try {
  const userList = await request(
    'petrov',
    '/admin/client-certificates/revocations',
  );
  assert(
    userList.status === 403,
    `Ordinary user received HTTP ${userList.status} instead of 403`,
  );

  const selfRevoke = await request(
    'ivanov',
    '/admin/client-certificates/revoke',
    'POST',
    {
      certificatePem: ivanovCertificatePem,
      reason: 'Automated self-revocation safety test',
    },
  );
  assert(
    selfRevoke.status === 400,
    `Administrator self-revocation returned HTTP ${selfRevoke.status}`,
  );

  const revoke = await request(
    'ivanov',
    '/admin/client-certificates/revoke',
    'POST',
    {
      certificatePem: petrovCertificatePem,
      reason: 'Automated admin API smoke test',
    },
  );
  assert(revoke.status === 201, `Revoke returned HTTP ${revoke.status}`);
  assert(revoke.data.active === true, 'Revocation record is not active');
  petrovWasRevoked = true;

  const rejectedIdentity = await request('petrov', '/ldap/me');
  assert(
    rejectedIdentity.status === 401,
    `Revoked Petrov certificate returned HTTP ${rejectedIdentity.status}`,
  );

  const restore = await request(
    'ivanov',
    '/admin/client-certificates/restore',
    'POST',
    {
      serialNumber: revoke.data.serialNumber,
    },
  );
  assert(restore.status === 201, `Restore returned HTTP ${restore.status}`);
  assert(restore.data.active === false, 'Restored record is still active');
  petrovWasRevoked = false;

  const restoredIdentity = await request('petrov', '/ldap/me');
  assert(
    restoredIdentity.status === 200 &&
      restoredIdentity.data.username === 'petrov',
    `Restored Petrov certificate returned HTTP ${restoredIdentity.status}`,
  );

  const audit = await request('ivanov', '/audit?limit=100');
  assert(audit.status === 200, `Audit returned HTTP ${audit.status}`);
  assert(
    audit.data.some(
      (event) => event.eventType === 'CLIENT_CERTIFICATE_REVOKED',
    ),
    'Certificate revocation audit event is missing',
  );
  assert(
    audit.data.some(
      (event) => event.eventType === 'CLIENT_CERTIFICATE_RESTORED',
    ),
    'Certificate restoration audit event is missing',
  );

  console.log(
    JSON.stringify(
      {
        nonAdministratorStatus: userList.status,
        selfRevocationStatus: selfRevoke.status,
        revokedCertificateStatus: rejectedIdentity.status,
        restoredCertificateStatus: restoredIdentity.status,
        auditEvents: [
          'CLIENT_CERTIFICATE_REVOKED',
          'CLIENT_CERTIFICATE_RESTORED',
        ],
        finalCertificateStatus: 'restored',
      },
      null,
      2,
    ),
  );
} finally {
  if (petrovWasRevoked) {
    const revocations = await request(
      'ivanov',
      '/admin/client-certificates/revocations',
    ).catch(() => null);
    const petrov = revocations?.data?.find(
      (record) => record.commonName === 'petrov' && record.active,
    );

    if (petrov) {
      await request(
        'ivanov',
        '/admin/client-certificates/restore',
        'POST',
        {
          serialNumber: petrov.serialNumber,
        },
      ).catch(() => undefined);
    }
  }
}
