import http from 'k6/http';
import { check, fail } from 'k6';
import { Rate, Trend } from 'k6/metrics';

const targetUrl = __ENV.TARGET_URL || 'https://diplom.demo.test:3000';
const certificatePath = __ENV.CLIENT_CERT || '/opt/lightweight-pam-loadtest/certs/petrov-cert.pem';
const keyPath = __ENV.CLIENT_KEY || '/opt/lightweight-pam-loadtest/certs/petrov-key.pem';
const marker = (__ENV.APPROVAL_MARKER || '').trim();

const workflowSuccess = new Rate('pam_approval_request_success');
const requestDuration = new Trend('pam_approval_request_duration', true);

export const options = {
  scenarios: { approval_request: { executor: 'shared-iterations', vus: 1, iterations: 1 } },
  tlsAuth: [{ cert: open(certificatePath), key: open(keyPath) }],
  tlsVersion: { min: 'tls1.2', max: 'tls1.2' },
  thresholds: {
    checks: ['rate==1'],
    pam_approval_request_success: ['rate==1'],
    pam_approval_request_duration: ['p(95)<3000'],
  },
  userAgent: 'Lightweight-PAM-k6/approval-request',
};

function parse(response) {
  try {
    return response.json();
  } catch {
    return undefined;
  }
}

export default function () {
  if (!marker) fail('APPROVAL_MARKER is required');
  const resourcesResponse = http.get(`${targetUrl}/resources`, {
    tags: { endpoint: 'approval-resources' },
  });
  const resources = parse(resourcesResponse);
  const requestedCode = (__ENV.RESOURCE_CODE || '').trim();
  const resource = Array.isArray(resources)
    ? requestedCode
      ? resources.find((item) => item.code === requestedCode)
      : resources.find((item) => item.availableNow === true && item.approvalRequired === true)
    : undefined;
  if (!resource) {
    fail(
      requestedCode
        ? `Approval resource ${requestedCode} is absent from the user catalogue`
        : 'No available resource requiring approval was found; set RESOURCE_CODE',
    );
  }
  if (!resource.approvalRequired) fail(`Resource ${resource.code} does not require approval`);

  const response = http.post(
    `${targetUrl}/access/request`,
    JSON.stringify({
      resource: resource.code,
      action: 'open_session',
      justification: `k6:${marker}`,
    }),
    {
      headers: { 'Content-Type': 'application/json' },
      tags: { endpoint: 'approval-request', resource: resource.code },
      timeout: __ENV.REQUEST_TIMEOUT || '15s',
    },
  );
  requestDuration.add(response.timings.duration, { resource: resource.code });
  const body = parse(response);
  const passed = check(response, {
    'approval request returned success': (item) => item.status === 200 || item.status === 201,
    'approval is pending': () => body?.pendingApproval === true,
    'approval identifier was returned': () => Boolean(body?.approval?.id),
    'approval marker was preserved': () => body?.approval?.justification === `k6:${marker}`,
  });
  workflowSuccess.add(passed, { resource: resource.code });
  if (body?.approval?.id) {
    console.log(`APPROVAL_CREATED marker=${marker} id=${body.approval.id} resource=${resource.code}`);
  }
}
