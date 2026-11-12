import http from 'k6/http';
import { check, fail } from 'k6';
import { Rate, Trend } from 'k6/metrics';

const targetUrl = __ENV.TARGET_URL || 'https://diplom.demo.test:3000';
const certificatePath = __ENV.CLIENT_CERT || '/opt/lightweight-pam-loadtest/certs/petrov-cert.pem';
const keyPath = __ENV.CLIENT_KEY || '/opt/lightweight-pam-loadtest/certs/petrov-key.pem';
const marker = (__ENV.APPROVAL_MARKER || '').trim();

const consumeSuccess = new Rate('pam_approval_consume_success');
const consumeDuration = new Trend('pam_approval_consume_duration', true);

export const options = {
  scenarios: { approval_consume: { executor: 'shared-iterations', vus: 1, iterations: 1 } },
  tlsAuth: [{ cert: open(certificatePath), key: open(keyPath) }],
  tlsVersion: { min: 'tls1.2', max: 'tls1.2' },
  thresholds: {
    checks: ['rate==1'],
    pam_approval_consume_success: ['rate==1'],
    pam_approval_consume_duration: ['p(95)<5000'],
  },
  userAgent: 'Lightweight-PAM-k6/approval-consume',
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
  const listResponse = http.get(`${targetUrl}/access/approvals`, {
    tags: { endpoint: 'approval-list-mine' },
  });
  const approvals = parse(listResponse);
  const approval = Array.isArray(approvals)
    ? approvals.find((item) => item.justification === `k6:${marker}`)
    : undefined;
  if (!approval) fail(`Approval with marker ${marker} was not found for the current user`);
  if (approval.status !== 'APPROVED') fail(`Approval ${approval.id} has status ${approval.status}`);

  const response = http.post(
    `${targetUrl}/access/request`,
    JSON.stringify({
      resource: approval.resourceCode,
      action: 'open_session',
      approvalId: approval.id,
      justification: `k6:${marker}`,
    }),
    {
      headers: { 'Content-Type': 'application/json' },
      tags: { endpoint: 'approval-consume', resource: approval.resourceCode },
      timeout: __ENV.REQUEST_TIMEOUT || '15s',
    },
  );
  consumeDuration.add(response.timings.duration, { resource: approval.resourceCode });
  const body = parse(response);
  let passed = check(response, {
    'approved access returned success': (item) => item.status === 200 || item.status === 201,
    'approved access was allowed': () => body?.allowed === true,
    'approved session identifier was returned': () => Boolean(body?.session?.sessionId),
  });

  if (body?.session?.launchUrl) {
    const launch = http.get(`${targetUrl}${body.session.launchUrl}`, {
      redirects: 3,
      tags: { endpoint: 'approved-connector-launch', resource: approval.resourceCode },
      timeout: __ENV.REQUEST_TIMEOUT || '15s',
    });
    passed =
      check(launch, {
        'approved connector returned a usable response': (item) => item.status >= 200 && item.status < 400,
      }) && passed;
  }

  if (body?.session?.sessionId) {
    const close = http.del(`${targetUrl}/access/sessions/${body.session.sessionId}`, null, {
      tags: { endpoint: 'approved-session-close', resource: approval.resourceCode },
    });
    passed = check(close, { 'approved session closed': (item) => item.status === 204 }) && passed;
  }
  consumeSuccess.add(passed, { resource: approval.resourceCode });
  console.log(`APPROVAL_CONSUMED marker=${marker} id=${approval.id}`);
}
