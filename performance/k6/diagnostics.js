import http from 'k6/http';
import { check } from 'k6';
import { Gauge, Rate, Trend } from 'k6/metrics';

const targetUrl = __ENV.TARGET_URL || 'https://diplom.demo.test:3000';
const certificatePath = __ENV.CLIENT_CERT || '/opt/lightweight-pam-loadtest/certs/admin1-cert.pem';
const keyPath = __ENV.CLIENT_KEY || '/opt/lightweight-pam-loadtest/certs/admin1-key.pem';
const refresh = (__ENV.REFRESH_DIAGNOSTICS || 'false').toLowerCase() === 'true';

const diagnosticsSuccess = new Rate('pam_diagnostics_success');
const componentAvailable = new Gauge('pam_diagnostic_component_available');
const componentLatency = new Trend('pam_diagnostic_component_latency', true);
const resourceAvailable = new Gauge('pam_diagnostic_resource_available');
const resourceLatency = new Trend('pam_diagnostic_resource_latency', true);

export const options = {
  scenarios: {
    diagnostics: {
      executor: 'shared-iterations',
      vus: Number(__ENV.VUS || 1),
      iterations: Number(__ENV.ITERATIONS || 1),
      maxDuration: __ENV.MAX_DURATION || '5m',
    },
  },
  tlsAuth: [{ cert: open(certificatePath), key: open(keyPath) }],
  tlsVersion: { min: 'tls1.2', max: 'tls1.2' },
  thresholds: {
    checks: ['rate>0.99'],
    pam_diagnostics_success: ['rate>0.99'],
    http_req_duration: ['p(95)<10000'],
  },
  userAgent: 'Lightweight-PAM-k6/diagnostics',
};

export default function () {
  const response = refresh
    ? http.post(`${targetUrl}/operations/diagnostics/refresh`, null, {
        tags: { endpoint: 'diagnostics-refresh' },
        timeout: __ENV.REQUEST_TIMEOUT || '30s',
      })
    : http.get(`${targetUrl}/operations/diagnostics`, {
        tags: { endpoint: 'diagnostics-summary' },
        timeout: __ENV.REQUEST_TIMEOUT || '30s',
      });
  let body;
  try {
    body = response.json();
  } catch {
    body = undefined;
  }
  const passed = check(response, {
    'diagnostics returned success': (item) => item.status === 200 || item.status === 201,
    'diagnostics has component list': () => Array.isArray(body?.components),
    'diagnostics has resource list': () => Array.isArray(body?.resources),
  });
  diagnosticsSuccess.add(passed);

  for (const component of body?.components || []) {
    componentAvailable.add(['HEALTHY', 'DISABLED'].includes(component.status) ? 1 : 0, {
      component: component.code,
      status: component.status,
    });
    if (Number.isFinite(component.latencyMs)) {
      componentLatency.add(component.latencyMs, { component: component.code });
    }
  }
  for (const resource of body?.resources || []) {
    resourceAvailable.add(['HEALTHY', 'DISABLED'].includes(resource.status) ? 1 : 0, {
      resource: resource.resourceCode,
      status: resource.status,
    });
    if (Number.isFinite(resource.latencyMs)) {
      resourceLatency.add(resource.latencyMs, { resource: resource.resourceCode });
    }
  }
}
