import http from 'k6/http';
import { check, sleep } from 'k6';

const targetUrl = __ENV.TARGET_URL || 'https://diplom.demo.test:3000';
const certificatePath = __ENV.CLIENT_CERT || '/opt/lightweight-pam-loadtest/certs/petrov-cert.pem';
const keyPath = __ENV.CLIENT_KEY || '/opt/lightweight-pam-loadtest/certs/petrov-key.pem';
const virtualUsers = Number(__ENV.VUS || 1);

export const options = {
  scenarios: {
    authenticated_reads: {
      executor: 'constant-vus',
      vus: virtualUsers,
      duration: __ENV.DURATION || '20s',
      gracefulStop: '5s',
    },
  },
  tlsAuth: [
    {
      cert: open(certificatePath),
      key: open(keyPath),
    },
  ],
  tlsVersion: {
    min: 'tls1.2',
    max: 'tls1.2',
  },
  thresholds: {
    checks: ['rate>0.99'],
    http_req_failed: ['rate<0.01'],
    http_req_duration: ['p(95)<750', 'p(99)<1500'],
  },
  userAgent: 'Lightweight-PAM-k6/authenticated-read',
};

export default function () {
  const identity = http.get(`${targetUrl}/ldap/me`, {
    tags: { endpoint: 'ldap-me' },
  });
  check(identity, {
    'identity returned 200': (response) => response.status === 200,
    'identity contains username': (response) => Boolean(response.json('username')),
  });

  const resources = http.get(`${targetUrl}/resources`, {
    tags: { endpoint: 'resources' },
  });
  check(resources, {
    'resources returned 200': (response) => response.status === 200,
    'resources returned an array': (response) => Array.isArray(response.json()),
  });

  // /ldap/me creates an audit event. Keep this profile deliberately paced.
  sleep(1);
}
