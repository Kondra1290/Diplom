import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

import pg from 'pg';

import { createPostgresClientConfig } from '../scripts/postgres-client-config.mjs';

process.loadEnvFile('.env');

const port = Number(process.env.PORT ?? 3000);
const tls = {
  hostname: 'localhost',
  port,
  ca: readFileSync(process.env.HTTPS_CA_PATH),
  cert: readFileSync('certs/ivanov-cert.pem'),
  key: readFileSync('certs/ivanov-key.pem'),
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
            headers: response.headers,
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

const identity = await request('/ldap/me');
assert(identity.status === 200, `GET /ldap/me returned ${identity.status}`);
assert(
  identity.data.groups.includes('privileged-resource-users'),
  'Ivanov is missing the privileged-resource-users LDAP group',
);
assert(
  !identity.data.groups.includes('password-manager-admins'),
  'The obsolete password-manager-admins LDAP group is still present',
);
assert(
  identity.headers['cache-control']?.includes('no-store'),
  'Protected responses are missing Cache-Control: no-store',
);

const resources = await request('/resources');
assert(resources.status === 200, `GET /resources returned ${resources.status}`);
const adminPanelAvailable = resources.data.some(
  (resource) => resource.code === 'admin-panel',
);

const targetResources =
  identity.data.groups.includes('privileged-resource-users') &&
  adminPanelAvailable
    ? ['admin-panel']
    : [];
const accessDecisions = [];

if (!adminPanelAvailable) {
  const policyDenied = await request('/access/request', 'POST', {
    resource: 'admin-panel',
    action: 'open_session',
  });
  assert(
    (policyDenied.status === 403 && policyDenied.data?.allowed === false) ||
      policyDenied.status === 404,
    `Unavailable admin-panel must fail closed: ${policyDenied.status}`,
  );
  assert(
    !Object.hasOwn(policyDenied.data ?? {}, 'secret'),
    'Unavailable admin-panel response exposed a secret',
  );
}

for (const resource of targetResources) {
  const access = await request('/access/request', 'POST', {
    resource,
    action: 'open_session',
    justification: 'Проверка работоспособности контура доступа',
  });

  if (access.status === 403) {
    assert(
      access.data?.allowed === false &&
        typeof access.data?.correlationId === 'string' &&
        !Object.hasOwn(access.data, 'secret'),
      `Policy denial for ${resource} was not fail-closed: ${JSON.stringify(access.data)}`,
    );
    accessDecisions.push({
      ...access.data,
      resource,
      expectedStatus: 'DENIED',
    });
    continue;
  }

  assert(
    access.status === 201,
    `POST /access/request for ${resource} returned ${access.status}`,
  );

  if (access.data.pendingApproval === true) {
    assert(
      access.data.allowed === false &&
        typeof access.data.correlationId === 'string' &&
        !Object.hasOwn(access.data, 'secret'),
      `Approval request for ${resource} exposed access or a secret`,
    );
    accessDecisions.push({
      ...access.data,
      resource,
      expectedStatus: 'AWAITING_APPROVAL',
    });
    continue;
  }

  assert(
    access.data.allowed === true,
    `OPA denied the live smoke request for ${resource}`,
  );
  assert(
    typeof access.data.correlationId === 'string',
    `Access response for ${resource} has no correlationId`,
  );
  assert(
    typeof access.data.session?.sessionId === 'string' &&
      typeof access.data.session?.launchUrl === 'string',
    `Access response for ${resource} has no brokered session`,
  );
  assert(
    !Object.hasOwn(access.data, 'secret'),
    `Access response for ${resource} exposed a secret`,
  );
  const close = await request(
    `/access/sessions/${encodeURIComponent(access.data.session.sessionId)}`,
    'DELETE',
  );
  assert(
    close.status === 204,
    `DELETE access session for ${resource} returned ${close.status}`,
  );
  accessDecisions.push({
    ...access.data,
    resource,
    expectedStatus: 'CLOSED',
  });
}

const audit = await request('/audit?limit=10');
const expectedAuditStatus = identity.data.canManageSystem ? 200 : 403;
assert(
  audit.status === expectedAuditStatus,
  `GET /audit returned ${audit.status}, expected ${expectedAuditStatus}`,
);

const { Client } = pg;
const database = new Client(createPostgresClientConfig());

await database.connect();

try {
  const requestRow = await database.query(
    `SELECT ar.correlation_id, ar.status, r.code
       FROM access_requests ar
       JOIN resources r ON r.id = ar.resource_id
      WHERE ar.correlation_id = ANY($1::uuid[])`,
    [accessDecisions.map((access) => access.correlationId)],
  );
  const auditCount = await database.query(
    `SELECT correlation_id, count(*)::integer AS count
       FROM audit_logs
      WHERE correlation_id = ANY($1::uuid[])
      GROUP BY correlation_id`,
    [accessDecisions.map((access) => access.correlationId)],
  );
  const sensitiveColumns = await database.query(
    `SELECT table_name, column_name
       FROM information_schema.columns
      WHERE table_schema = 'public'
        AND table_name IN ('resources', 'access_requests', 'audit_logs')
        AND column_name ~ '(password|secret_value|token|private_key)'`,
  );

  assert(
    requestRow.rows.length === accessDecisions.length,
    'One or more access requests were not persisted',
  );
  assert(
    requestRow.rows.every((row) => {
      const decision = accessDecisions.find(
        (access) => access.correlationId === row.correlation_id,
      );
      return row.status === decision?.expectedStatus;
    }),
    'One or more access requests have an unexpected terminal status',
  );
  assert(
    auditCount.rows.length === accessDecisions.length &&
      auditCount.rows.every((row) => row.count >= 3),
    'One or more audit chains are incomplete',
  );
  assert(
    sensitiveColumns.rows.length === 0,
    'Application metadata tables contain a sensitive-value column',
  );
} finally {
  await database.end();
}

console.log(
  JSON.stringify(
    {
      identity: {
        username: identity.data.username,
        role: identity.data.role,
      },
      resourceCatalog: resources.data.map((resource) => resource.code),
      access: accessDecisions.map((access) => ({
        resource: access.resource,
        allowed: access.allowed,
        correlationId: access.correlationId,
        sessionCreated: typeof access.session?.sessionId === 'string',
        requestStatus: access.expectedStatus,
        secretExposed: Object.hasOwn(access, 'secret'),
      })),
      auditEndpointStatus: audit.status,
      protectedResponseCaching: 'disabled',
      database: {
        accessRequestStatus: 'verified against the current policy decision',
        auditChain: 'complete',
        sensitiveValueColumns: 'none',
      },
    },
    null,
    2,
  ),
);
