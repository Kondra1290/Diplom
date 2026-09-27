import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const port = Number(process.env.PORT ?? 3000);
const ca = readFileSync(process.env.HTTPS_CA_PATH);
const certificates = {
  admin1: {
    cert: readFileSync('certs/admin1-cert.pem'),
    key: readFileSync('certs/admin1-key.pem'),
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

const petrovSerialNumber = new X509Certificate(certificates.petrov.cert)
  .serialNumber;
const administratorSerialNumber = new X509Certificate(certificates.admin1.cert)
  .serialNumber;
let petrovWasSuspended = false;

try {
  const userList = await request('petrov', '/admin/demo-client-certificates');
  assert(
    userList.status === 403,
    `Ordinary user received HTTP ${userList.status} instead of 403`,
  );

  const selfRevoke = await request(
    'admin1',
    '/admin/demo-client-certificates/revoke',
    'POST',
    {
      serialNumber: administratorSerialNumber,
    },
  );
  assert(
    selfRevoke.status === 400,
    `Administrator self-revocation returned HTTP ${selfRevoke.status}`,
  );

  const suspend = await request(
    'admin1',
    '/admin/demo-client-certificates/suspend',
    'POST',
    {
      serialNumber: petrovSerialNumber,
    },
  );
  assert(suspend.status === 201, `Suspend returned HTTP ${suspend.status}`);
  assert(suspend.data.status === 'SUSPENDED', 'Certificate is not suspended');
  petrovWasSuspended = true;

  const rejectedIdentity = await request('petrov', '/ldap/me');
  assert(
    rejectedIdentity.status === 401,
    `Revoked Petrov certificate returned HTTP ${rejectedIdentity.status}`,
  );

  const restore = await request(
    'admin1',
    '/admin/demo-client-certificates/restore',
    'POST',
    {
      serialNumber: suspend.data.serialNumber,
    },
  );
  assert(restore.status === 201, `Restore returned HTTP ${restore.status}`);
  assert(restore.data.status === 'ACTIVE', 'Certificate is still revoked');
  petrovWasSuspended = false;

  const restoredIdentity = await request('petrov', '/ldap/me');
  assert(
    restoredIdentity.status === 200 &&
      restoredIdentity.data.username === 'petrov',
    `Restored Petrov certificate returned HTTP ${restoredIdentity.status}`,
  );

  const audit = await request('admin1', '/audit?limit=100');
  assert(audit.status === 200, `Audit returned HTTP ${audit.status}`);
  assert(
    audit.data.some(
      (event) => event.eventType === 'CLIENT_CERTIFICATE_SUSPENDED',
    ),
    'Certificate suspension audit event is missing',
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
          'CLIENT_CERTIFICATE_SUSPENDED',
          'CLIENT_CERTIFICATE_RESTORED',
        ],
        finalCertificateStatus: 'restored',
      },
      null,
      2,
    ),
  );
} finally {
  if (petrovWasSuspended) {
    const revocations = await request(
      'admin1',
      '/admin/demo-client-certificates',
    ).catch(() => null);
    const petrov = revocations?.data?.find(
      (record) =>
        record.commonName === 'petrov' && record.status === 'SUSPENDED',
    );

    if (petrov) {
      await request('admin1', '/admin/demo-client-certificates/restore', 'POST', {
        serialNumber: petrov.serialNumber,
      }).catch(() => undefined);
    }
  }
}
