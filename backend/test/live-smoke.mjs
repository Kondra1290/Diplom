import { readFileSync } from 'node:fs';
import https from 'node:https';
import process from 'node:process';

import pg from 'pg';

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
assert(
  resources.data.some((resource) => resource.code === 'test-app'),
  'Resource test-app is missing from the catalog',
);
assert(
  resources.data.some((resource) => resource.code === 'admin-panel'),
  'Resource admin-panel is missing from the catalog',
);

const targetResources =
  identity.data.role === 'admin' ? ['test-app', 'admin-panel'] : ['test-app'];
const accessResults = [];

for (const resource of targetResources) {
  const access = await request('/access/request', 'POST', {
    resource,
    action: 'open_session',
  });
  assert(
    access.status === 201,
    `POST /access/request for ${resource} returned ${access.status}`,
  );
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
  accessResults.push(access.data);

  const close = await request(
    `/access/sessions/${encodeURIComponent(access.data.session.sessionId)}`,
    'DELETE',
  );
  assert(
    close.status === 204,
    `DELETE access session for ${resource} returned ${close.status}`,
  );
}

const audit = await request('/audit?limit=10');
const expectedAuditStatus = identity.data.canManageSystem ? 200 : 403;
assert(
  audit.status === expectedAuditStatus,
  `GET /audit returned ${audit.status}, expected ${expectedAuditStatus}`,
);

const { Client } = pg;
const database = new Client({
  host: process.env.PGHOST,
  port: Number(process.env.PGPORT),
  user: process.env.PGUSER,
  password: process.env.PGPASSWORD,
  database: process.env.PGDATABASE,
});

await database.connect();

try {
  const requestRow = await database.query(
    `SELECT ar.correlation_id, ar.status, r.code
       FROM access_requests ar
       JOIN resources r ON r.id = ar.resource_id
      WHERE ar.correlation_id = ANY($1::uuid[])`,
    [accessResults.map((access) => access.correlationId)],
  );
  const auditCount = await database.query(
    `SELECT correlation_id, count(*)::integer AS count
       FROM audit_logs
      WHERE correlation_id = ANY($1::uuid[])
      GROUP BY correlation_id`,
    [accessResults.map((access) => access.correlationId)],
  );
  const sensitiveColumns = await database.query(
    `SELECT table_name, column_name
       FROM information_schema.columns
      WHERE table_schema = 'public'
        AND table_name IN ('resources', 'access_requests', 'audit_logs')
        AND column_name ~ '(password|secret_value|token|private_key)'`,
  );

  assert(
    requestRow.rows.length === accessResults.length,
    'One or more access requests were not persisted',
  );
  assert(
    requestRow.rows.every((row) => row.status === 'CLOSED'),
    'One or more access requests are not CLOSED',
  );
  assert(
    auditCount.rows.length === accessResults.length &&
      auditCount.rows.every((row) => row.count >= 5),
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
      access: accessResults.map((access) => ({
        resource: access.resource,
        allowed: access.allowed,
        correlationId: access.correlationId,
        sessionCreated: typeof access.session?.sessionId === 'string',
        secretExposed: Object.hasOwn(access, 'secret'),
      })),
      auditEndpointStatus: audit.status,
      protectedResponseCaching: 'disabled',
      database: {
        accessRequestStatus: 'CLOSED',
        auditChain: 'complete',
        sensitiveValueColumns: 'none',
      },
    },
    null,
    2,
  ),
);
