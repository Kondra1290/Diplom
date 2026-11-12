import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter, Gauge, Trend } from 'k6/metrics';

const targetUrl = __ENV.TARGET_URL || 'https://diplom.demo.test:3000';
const certificatePath = __ENV.CLIENT_CERT || '/opt/lightweight-pam-loadtest/certs/admin1-cert.pem';
const keyPath = __ENV.CLIENT_KEY || '/opt/lightweight-pam-loadtest/certs/admin1-key.pem';

const systemHealthy = new Gauge('pam_system_healthy');
const componentAvailable = new Gauge('pam_resilience_component_available');
const componentLatency = new Trend('pam_resilience_component_latency', true);
const stateChanges = new Counter('pam_resilience_state_observations');

export const options = {
  scenarios: {
    resilience_observer: {
      executor: 'constant-vus',
      vus: 1,
      duration: __ENV.DURATION || '3m',
      gracefulStop: '10s',
    },
  },
  tlsAuth: [{ cert: open(certificatePath), key: open(keyPath) }],
  tlsVersion: { min: 'tls1.2', max: 'tls1.2' },
  thresholds: {
    checks: ['rate>0.99'],
    http_req_duration: ['p(95)<15000'],
  },
  userAgent: 'Lightweight-PAM-k6/resilience-observer',
};

export default function () {
  const response = http.post(`${targetUrl}/operations/diagnostics/refresh`, null, {
    tags: { endpoint: 'resilience-diagnostics-refresh' },
    timeout: __ENV.REQUEST_TIMEOUT || '30s',
  });
  let body;
  try {
    body = response.json();
  } catch {
    body = undefined;
  }
  check(response, {
    'diagnostics transport remains available': (item) =>
      item.status === 200 || item.status === 201,
    'diagnostics response is structured': () => Array.isArray(body?.components),
  });
  systemHealthy.add(body?.status === 'HEALTHY' ? 1 : 0, { status: body?.status || 'NO_RESPONSE' });
  for (const component of body?.components || []) {
    const available = ['HEALTHY', 'DISABLED'].includes(component.status);
    componentAvailable.add(available ? 1 : 0, {
      component: component.code,
      status: component.status,
    });
    stateChanges.add(1, { component: component.code, status: component.status });
    if (Number.isFinite(component.latencyMs)) {
      componentLatency.add(component.latencyMs, { component: component.code });
    }
  }
  sleep(Number(__ENV.OBSERVATION_INTERVAL_SECONDS || 5));
}
