import { existsSync, readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

import pg from 'pg';

import { createPostgresClientConfig } from '../scripts/postgres-client-config.mjs';

process.loadEnvFile('.env');

for (const path of ['certs/petrov-cert.pem', 'certs/petrov-key.pem']) {
  if (!existsSync(path)) {
    throw new Error(
      `Required test certificate is missing: ${path}. Run ldap/create-client-certificate.ps1 first.`,
    );
  }
}

const port = Number(process.env.PORT ?? 3000);
const tls = {
  hostname: 'localhost',
  port,
  ca: readFileSync(process.env.HTTPS_CA_PATH),
  cert: readFileSync('certs/petrov-cert.pem'),
  key: readFileSync('certs/petrov-key.pem'),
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

    req.on('error', reject);
    req.end(requestBody);
  });
}

function assert(condition, message) {
  if (!condition) {
    throw new Error(message);
  }
}

function describeAccessResponse(response) {
  return JSON.stringify({
    status: response.status,
    allowed: response.data?.allowed,
    reason: response.data?.reason,
    error: response.data?.error,
    message: response.data?.message,
  });
}

const identity = await request('/ldap/me');
assert(identity.status === 200, `GET /ldap/me returned ${identity.status}`);
assert(identity.data.username === 'petrov', 'Unexpected LDAP username');
assert(identity.data.role === 'user', 'Petrov unexpectedly has admin role');
assert(
  identity.data.groups.includes('employees'),
  'Petrov is not a member of employees',
);
assert(
  !identity.data.groups.includes('privileged-resource-users'),
  'Petrov unexpectedly belongs to privileged-resource-users',
);

const resources = await request('/resources');
assert(resources.status === 200, `GET /resources returned ${resources.status}`);
const testAppAvailable = resources.data.some(
  (resource) => resource.code === 'test-app',
);
assert(
  !resources.data.some((resource) => resource.code === 'admin-panel'),
  'Denied resource admin-panel is visible in the filtered catalog',
);

const allowedAccess = await request('/access/request', 'POST', {
  resource: 'test-app',
  action: 'open_session',
});
if (testAppAvailable) {
  assert(
    allowedAccess.status === 201 && allowedAccess.data.allowed === true,
    `Petrov could not access test-app: ${describeAccessResponse(allowedAccess)}`,
  );
} else {
  assert(
    (allowedAccess.status === 403 && allowedAccess.data?.allowed === false) ||
      allowedAccess.status === 404,
    `Test-app must fail closed outside its current policy window: ${describeAccessResponse(allowedAccess)}`,
  );
}

const deniedAccess = await request('/access/request', 'POST', {
  resource: 'admin-panel',
  action: 'open_session',
});
assert(
  (deniedAccess.status === 403 && deniedAccess.data?.allowed === false) ||
    deniedAccess.status === 404,
  `Petrov was not denied access to admin-panel: ${describeAccessResponse(deniedAccess)}`,
);
if (deniedAccess.status === 403) {
  assert(
    deniedAccess.data.reason === 'denied_by_policy',
    'Unexpected deny reason',
  );
  assert(
    typeof deniedAccess.data.correlationId === 'string',
    'Denied request has no correlationId',
  );
}
if (testAppAvailable) {
  assert(
    typeof allowedAccess.data.session?.sessionId === 'string',
    'Allowed response has no brokered session',
  );
}
assert(
  !Object.hasOwn(allowedAccess.data, 'secret'),
  'Allowed response exposed a secret',
);

if (testAppAvailable) {
  const closeAllowedSession = await request(
    `/access/sessions/${encodeURIComponent(allowedAccess.data.session.sessionId)}`,
    'DELETE',
  );
  assert(
    closeAllowedSession.status === 204,
    `Could not close Petrov session: ${closeAllowedSession.status}`,
  );
}

const audit = await request('/audit?limit=10');
assert(
  audit.status === 403,
  `Petrov unexpectedly accessed the audit endpoint: ${audit.status}`,
);

const { Client } = pg;
const database = new Client(createPostgresClientConfig());

await database.connect();

try {
  const correlationIds = [
    allowedAccess.data?.correlationId,
    deniedAccess.data?.correlationId,
  ].filter((value) => typeof value === 'string');
  const requests = await database.query(
    `SELECT ar.correlation_id, ar.status, r.code
       FROM access_requests ar
       JOIN resources r ON r.id = ar.resource_id
      WHERE ar.correlation_id = ANY($1::uuid[])`,
    [correlationIds],
  );
  const deniedEvents =
    deniedAccess.status === 403
      ? await database.query(
          `SELECT aet.code
             FROM audit_logs al
             JOIN audit_event_types aet ON aet.id = al.event_type_id
            WHERE al.correlation_id = $1`,
          [deniedAccess.data.correlationId],
        )
      : { rows: [] };
  const deniedEventCodes = deniedEvents.rows.map((row) => row.code);

  if (allowedAccess.status !== 404) {
    assert(
      requests.rows.some(
        (row) =>
          row.code === 'test-app' &&
          row.status === (testAppAvailable ? 'CLOSED' : 'DENIED'),
      ),
      'Test-app access request was not persisted with its expected status',
    );
  }
  if (deniedAccess.status === 403) {
    assert(
      requests.rows.some(
        (row) => row.code === 'admin-panel' && row.status === 'DENIED',
      ),
      'Denied access request was not persisted as DENIED',
    );
    assert(
      deniedEventCodes.includes('OPA_DENY'),
      'OPA_DENY audit event is missing',
    );
    assert(
      !deniedEventCodes.some((code) => code.startsWith('VAULT_')),
      'Vault was called after the OPA deny decision',
    );
  }
} finally {
  await database.end();
}

console.log(
  JSON.stringify(
    {
      identity: {
        username: identity.data.username,
        role: identity.data.role,
        groups: identity.data.groups,
      },
      resourceCatalog: resources.data.map((resource) => resource.code),
      allowedAccess: {
        resource: 'test-app',
        status: allowedAccess.status,
        requestStatus: testAppAvailable ? 'CLOSED' : 'DENIED',
        sessionCreated: testAppAvailable,
        policyWindowOpen: testAppAvailable,
        secretExposed: Object.hasOwn(allowedAccess.data, 'secret'),
      },
      deniedAccess: {
        resource: 'admin-panel',
        status: deniedAccess.status,
        reason:
          deniedAccess.status === 403
            ? deniedAccess.data.reason
            : 'resource_unavailable',
        requestStatus: deniedAccess.status === 403 ? 'DENIED' : 'NOT_CREATED',
        vaultCalled: false,
      },
      auditEndpointStatus: audit.status,
    },
    null,
    2,
  ),
);
