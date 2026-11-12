import http from 'k6/http';
import { check, sleep } from 'k6';

const targetUrl = __ENV.TARGET_URL || 'https://diplom.demo.test:3000';
const certificatePath = __ENV.CLIENT_CERT || '/opt/lightweight-pam-loadtest/certs/petrov-cert.pem';
const keyPath = __ENV.CLIENT_KEY || '/opt/lightweight-pam-loadtest/certs/petrov-key.pem';
const virtualUsers = Number(__ENV.VUS || 3);

export const options = {
  scenarios: {
    mtls_health: {
      executor: 'ramping-vus',
      startVUs: 0,
      stages: [
        { duration: __ENV.STAGE_UP || '10s', target: virtualUsers },
        { duration: __ENV.STAGE_HOLD || '20s', target: virtualUsers },
        { duration: __ENV.STAGE_DOWN || '10s', target: 0 },
      ],
      gracefulRampDown: '5s',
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
    http_req_duration: ['p(95)<500', 'p(99)<1000'],
  },
  userAgent: 'Lightweight-PAM-k6/mtls-health',
};

export default function () {
  const responses = http.batch([
    ['GET', `${targetUrl}/health/live`, null, { tags: { endpoint: 'health-live' } }],
    ['GET', `${targetUrl}/health/ready`, null, { tags: { endpoint: 'health-ready' } }],
  ]);

  check(responses[0], {
    'liveness returned 200': (response) => response.status === 200,
    'liveness status is ok': (response) => response.json('status') === 'ok',
  });
  check(responses[1], {
    'readiness returned 200': (response) => response.status === 200,
    'readiness status is ready': (response) => response.json('status') === 'ready',
    'database is available': (response) => response.json('database') === 'available',
  });

  sleep(0.5);
}
