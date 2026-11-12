import http from 'k6/http';
import { check, group, sleep } from 'k6';
import { Rate, Trend } from 'k6/metrics';

const targetUrl = __ENV.TARGET_URL || 'https://diplom.demo.test:3000';
const certificatePath =
  __ENV.CLIENT_CERT || '/opt/lightweight-pam-loadtest/certs/petrov-cert.pem';
const keyPath =
  __ENV.CLIENT_KEY || '/opt/lightweight-pam-loadtest/certs/petrov-key.pem';
const readProfile = (__ENV.READ_PROFILE || 'identity').toLowerCase();
const iterations = Number(__ENV.ITERATIONS || 0);

const profileEndpoints = {
  identity: [{ name: 'ldap-me', path: '/ldap/me', shape: 'identity' }],
  catalog: [{ name: 'resources', path: '/resources', shape: 'array' }],
  combined: [
    { name: 'ldap-me', path: '/ldap/me', shape: 'identity' },
    { name: 'resources', path: '/resources', shape: 'array' },
  ],
  audit: [
    {
      name: 'audit',
      path: `/audit?limit=${Number(__ENV.AUDIT_LIMIT || 200)}&offset=0`,
      shape: 'array',
    },
  ],
  'admin-lists': [
    { name: 'admin-users', path: '/admin/users', shape: 'array' },
    { name: 'admin-resources', path: '/admin/resources', shape: 'array' },
    {
      name: 'certificate-bindings',
      path: '/admin/demo-client-certificates/bindings',
      shape: 'array',
    },
    {
      name: 'software-certificate-enrollments',
      path: '/admin/software-certificate-enrollments',
      shape: 'array',
    },
    {
      name: 'token-enrollments',
      path: '/admin/token-enrollments',
      shape: 'array',
    },
    {
      name: 'hardware-tokens',
      path: '/admin/token-enrollments/tokens',
      shape: 'array',
    },
    {
      name: 'trusted-devices',
      path: '/admin/trusted-devices',
      shape: 'array',
    },
    {
      name: 'trusted-device-enrollments',
      path: '/admin/trusted-devices/enrollment-requests',
      shape: 'array',
    },
    {
      name: 'access-approvals',
      path: '/admin/access-approvals',
      shape: 'array',
    },
    {
      name: 'resource-policy-changes',
      path: '/admin/resource-policy-changes',
      shape: 'array',
    },
  ],
  'approver-lists': [
    {
      name: 'access-approvals',
      path: '/approver/access-approvals',
      shape: 'array',
    },
    {
      name: 'resource-policy-changes',
      path: '/approver/resource-policy-changes',
      shape: 'array',
    },
    {
      name: 'software-certificate-enrollments',
      path: '/approver/software-certificate-enrollments',
      shape: 'array',
    },
    {
      name: 'token-enrollments',
      path: '/approver/token-enrollments',
      shape: 'array',
    },
    {
      name: 'token-actions',
      path: '/approver/token-enrollments/token-actions',
      shape: 'array',
    },
    {
      name: 'trusted-devices',
      path: '/approver/trusted-devices',
      shape: 'array',
    },
    {
      name: 'trusted-device-enrollments',
      path: '/approver/trusted-devices/enrollment-requests',
      shape: 'array',
    },
    {
      name: 'trusted-device-deletions',
      path: '/approver/trusted-devices/deletion-requests',
      shape: 'array',
    },
  ],
};

if (!profileEndpoints[readProfile]) {
  throw new Error(
    `Unknown READ_PROFILE=${readProfile}; expected identity, catalog, combined, audit, admin-lists, or approver-lists`,
  );
}

const scenario = iterations > 0
  ? {
      executor: 'shared-iterations',
      vus: Number(__ENV.VUS || 1),
      iterations,
      maxDuration: __ENV.MAX_DURATION || '5m',
    }
  : {
      executor: 'constant-vus',
      vus: Number(__ENV.VUS || 1),
      duration: __ENV.DURATION || '30s',
      gracefulStop: '5s',
    };

const readSuccess = new Rate('pam_server_read_success');
const readDuration = new Trend('pam_server_read_duration', true);

export const options = {
  scenarios: { server_reads: scenario },
  tlsAuth: [{ cert: open(certificatePath), key: open(keyPath) }],
  tlsVersion: { min: 'tls1.2', max: 'tls1.2' },
  thresholds: {
    checks: ['rate>0.99'],
    http_req_failed: ['rate<0.01'],
    pam_server_read_success: ['rate>0.99'],
    pam_server_read_duration: ['p(95)<1000', 'p(99)<2000'],
  },
  userAgent: `Lightweight-PAM-k6/server-read-${readProfile}`,
};

function hasExpectedShape(response, shape) {
  let body;
  try {
    body = response.json();
  } catch {
    return false;
  }
  if (shape === 'identity') {
    return Boolean(body?.username);
  }
  return Array.isArray(body);
}

export default function () {
  group(readProfile, () => {
    for (const endpoint of profileEndpoints[readProfile]) {
      const response = http.get(`${targetUrl}${endpoint.path}`, {
        tags: { endpoint: endpoint.name, read_profile: readProfile },
        timeout: __ENV.REQUEST_TIMEOUT || '15s',
      });
      const passed = check(response, {
        [`${endpoint.name}: HTTP 200`]: (item) => item.status === 200,
        [`${endpoint.name}: expected JSON`]: (item) =>
          item.status === 200 && hasExpectedShape(item, endpoint.shape),
      });
      if (!passed) {
        const responseBody = String(response.body || '')
          .replace(/[\r\n]+/g, ' ')
          .slice(0, 300);
        console.error(
          `SERVER_READ_FAILURE profile=${readProfile} endpoint=${endpoint.name} ` +
            `status=${response.status} error_code=${response.error_code || ''} ` +
            `error=${response.error || ''} body=${responseBody}`,
        );
      }
      readSuccess.add(passed, { endpoint: endpoint.name, read_profile: readProfile });
      readDuration.add(response.timings.duration, {
        endpoint: endpoint.name,
        read_profile: readProfile,
      });
    }
  });
  sleep(Number(__ENV.SLEEP_SECONDS || 1));
}
