import { existsSync, readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

process.loadEnvFile('.env');

const port = Number(process.env.PORT ?? 3000);
const ca = readFileSync(process.env.HTTPS_CA_PATH);
const systemAdministratorUsername =
  process.env.SYSTEM_ADMIN_TEST_USERNAME ?? 'admin1';
const systemAdministratorCertificatePath = `certs/${systemAdministratorUsername}-cert.pem`;
const systemAdministratorKeyPath = `certs/${systemAdministratorUsername}-key.pem`;

if (
  !existsSync(systemAdministratorCertificatePath) ||
  !existsSync(systemAdministratorKeyPath)
) {
  process.stderr.write(
    `System administrator certificate is missing for ${systemAdministratorUsername}. Create it before running this test.\n`,
  );
  process.exit(1);
}

const certificates = {
  [systemAdministratorUsername]: {
    cert: readFileSync(systemAdministratorCertificatePath),
    key: readFileSync(systemAdministratorKeyPath),
  },
  petrov: {
    cert: readFileSync('certs/petrov-cert.pem'),
    key: readFileSync('certs/petrov-key.pem'),
  },
};
const temporaryUsername = `pmtest${Date.now().toString(36)}`;
let created = false;

function request(username, path, method = 'GET', body) {
  return new Promise((resolve, reject) => {
    const requestBody = body === undefined ? undefined : JSON.stringify(body);
    const req = https.request(
      {
        hostname: 'localhost',
        port,
        path,
        method,
        ca,
        ...certificates[username],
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
        let raw = '';

        response.setEncoding('utf8');
        response.on('data', (chunk) => {
          raw += chunk;
        });
        response.on('end', () => {
          let data = null;

          if (raw) {
            try {
              data = JSON.parse(raw);
            } catch {
              data = raw;
            }
          }

          resolve({ status: response.statusCode, data });
        });
      },
    );

    req.once('error', reject);
    req.end(requestBody);
  });
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

try {
  const deniedList = await request('petrov', '/admin/users');
  assert(
    deniedList.status === 403,
    `Ordinary user received HTTP ${deniedList.status} instead of 403`,
  );

  const initialList = await request(
    systemAdministratorUsername,
    '/admin/users',
  );
  assert(
    initialList.status === 200,
    `Administrator user list returned HTTP ${initialList.status}: ${JSON.stringify(initialList.data)}`,
  );

  const resourceCatalog = await request(
    systemAdministratorUsername,
    '/admin/resources',
  );
  const postgresResource = resourceCatalog.data?.find(
    (resource) => resource.code === 'postgres-demo',
  );
  const postgresReader = postgresResource?.credentialReferences?.find(
    (reference) => reference.label.includes('только чтение'),
  );
  assert(
    resourceCatalog.status === 200 && postgresReader?.id,
    'PostgreSQL read-only credential reference is missing from the administrative catalog',
  );

  const create = await request(
    systemAdministratorUsername,
    '/admin/users',
    'POST',
    {
      username: temporaryUsername,
      firstName: 'Temporary',
      middleName: 'Security',
      surname: 'Test',
      resourceAccesses: [{ resourceCode: 'test-app', accessLevel: 'standard' }],
    },
  );
  assert(
    create.status === 201,
    `LDAP user creation returned HTTP ${create.status}: ${JSON.stringify(create.data)}`,
  );
  created = true;
  assert(
    create.data?.username === temporaryUsername,
    'Created LDAP user has an unexpected username',
  );
  assert(
    create.data?.groups?.includes('employees'),
    'Created LDAP user is missing the employees group',
  );
  assert(
    create.data?.resourceAccesses?.some(
      (assignment) => assignment.resourceCode === 'test-app',
    ),
    'Created LDAP user is missing the test-app assignment',
  );
  assert(
    !Object.hasOwn(create.data ?? {}, 'password'),
    'LDAP user administration response exposed a password',
  );

  const updateAccess = await request(
    systemAdministratorUsername,
    `/admin/users/${encodeURIComponent(temporaryUsername)}/access`,
    'PATCH',
    {
      resourceAccesses: [
        { resourceCode: 'grafana', accessLevel: 'standard' },
        {
          resourceCode: 'postgres-demo',
          credentialReferenceId: postgresReader.id,
          accessLevel: 'standard',
        },
      ],
    },
  );
  assert(
    updateAccess.status === 200 &&
      updateAccess.data?.groups?.includes('grafana-users') &&
      updateAccess.data?.resourceAccesses?.some(
        (assignment) =>
          assignment.resourceCode === 'postgres-demo' &&
          assignment.credentialReferenceId === postgresReader.id &&
          assignment.accessLevel === 'standard',
      ) &&
      !updateAccess.data?.groups?.includes('employees'),
    `LDAP user access update failed: HTTP ${updateAccess.status}: ${JSON.stringify(updateAccess.data)}`,
  );

  const afterCreate = await request(
    systemAdministratorUsername,
    '/admin/users',
  );
  assert(
    afterCreate.status === 200 &&
      afterCreate.data.some((user) => user.username === temporaryUsername),
    'Created LDAP user is missing from the administrative list',
  );

  const remove = await request(
    systemAdministratorUsername,
    `/admin/users/${encodeURIComponent(temporaryUsername)}`,
    'DELETE',
  );
  assert(
    remove.status === 200,
    `LDAP user deletion returned HTTP ${remove.status}: ${JSON.stringify(remove.data)}`,
  );
  created = false;

  const afterDelete = await request(
    systemAdministratorUsername,
    '/admin/users',
  );
  assert(
    afterDelete.status === 200 &&
      !afterDelete.data.some((user) => user.username === temporaryUsername),
    'Deleted LDAP user remained in the administrative list',
  );

  const createdAudit = await request(
    systemAdministratorUsername,
    '/audit?eventType=LDAP_USER_CREATED&limit=100',
  );
  const deletedAudit = await request(
    systemAdministratorUsername,
    '/audit?eventType=LDAP_USER_DELETED&limit=100',
  );
  const accessUpdatedAudit = await request(
    systemAdministratorUsername,
    '/audit?eventType=LDAP_USER_ACCESS_UPDATED&limit=100',
  );
  assert(
    createdAudit.status === 200 &&
      createdAudit.data.some((event) => event.objectName === temporaryUsername),
    'LDAP user creation audit event was not found',
  );
  assert(
    deletedAudit.status === 200 &&
      deletedAudit.data.some((event) => event.objectName === temporaryUsername),
    'LDAP user deletion audit event was not found',
  );
  assert(
    accessUpdatedAudit.status === 200 &&
      accessUpdatedAudit.data.some(
        (event) => event.objectName === temporaryUsername,
      ),
    'LDAP user access update audit event was not found',
  );

  console.log(
    JSON.stringify(
      {
        ordinaryUserStatus: deniedList.status,
        created: true,
        listedAfterCreate: true,
        accessUpdated: true,
        deleted: true,
        absentAfterDelete: true,
        auditChain: 'complete',
        passwordExposed: false,
      },
      null,
      2,
    ),
  );
} catch (error) {
  const nestedErrors = Array.isArray(error?.errors) ? error.errors : [];
  const backendUnavailable =
    error?.code === 'ECONNREFUSED' ||
    nestedErrors.some((nestedError) => nestedError?.code === 'ECONNREFUSED');

  process.stderr.write(
    backendUnavailable
      ? `Backend HTTPS is unavailable on localhost:${port}. Start the project and verify the port before running this test.\n`
      : `${error instanceof Error ? error.message : 'LDAP administration test failed.'}\n`,
  );
  process.exitCode = 1;
} finally {
  if (created) {
    const cleanup = await request(
      systemAdministratorUsername,
      `/admin/users/${encodeURIComponent(temporaryUsername)}`,
      'DELETE',
    ).catch(() => undefined);

    if (!cleanup || cleanup.status !== 200) {
      console.error(
        `WARNING: temporary LDAP user cleanup failed: ${temporaryUsername}`,
      );
    }
  }
}
