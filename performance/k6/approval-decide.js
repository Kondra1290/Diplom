import http from 'k6/http';
import { check, fail } from 'k6';
import { Rate, Trend } from 'k6/metrics';

const targetUrl = __ENV.TARGET_URL || 'https://diplom.demo.test:3000';
const certificatePath = __ENV.CLIENT_CERT || '/opt/lightweight-pam-loadtest/certs/approver1-cert.pem';
const keyPath = __ENV.CLIENT_KEY || '/opt/lightweight-pam-loadtest/certs/approver1-key.pem';
const marker = (__ENV.APPROVAL_MARKER || '').trim();
const decision = (__ENV.APPROVAL_DECISION || 'approve').toLowerCase();

const decisionSuccess = new Rate('pam_approval_decision_success');
const decisionDuration = new Trend('pam_approval_decision_duration', true);

export const options = {
  scenarios: { approval_decision: { executor: 'shared-iterations', vus: 1, iterations: 1 } },
  tlsAuth: [{ cert: open(certificatePath), key: open(keyPath) }],
  tlsVersion: { min: 'tls1.2', max: 'tls1.2' },
  thresholds: {
    checks: ['rate==1'],
    pam_approval_decision_success: ['rate==1'],
    pam_approval_decision_duration: ['p(95)<2000'],
  },
  userAgent: 'Lightweight-PAM-k6/approval-decide',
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
  if (!['approve', 'reject'].includes(decision)) fail('APPROVAL_DECISION must be approve or reject');

  const pendingResponse = http.get(`${targetUrl}/approver/access-approvals?status=PENDING`, {
    tags: { endpoint: 'approval-list-pending' },
  });
  const pending = parse(pendingResponse);
  const approval = Array.isArray(pending)
    ? pending.find((item) => item.justification === `k6:${marker}`)
    : undefined;
  if (!approval) fail(`Pending approval with marker ${marker} was not found`);

  const response = http.post(
    `${targetUrl}/approver/access-approvals/${approval.id}/${decision}`,
    JSON.stringify({ comment: `k6 ${decision} ${marker}` }),
    {
      headers: { 'Content-Type': 'application/json' },
      tags: { endpoint: `approval-${decision}`, resource: approval.resourceCode },
      timeout: __ENV.REQUEST_TIMEOUT || '15s',
    },
  );
  decisionDuration.add(response.timings.duration, { decision });
  const body = parse(response);
  const expectedStatus = decision === 'approve' ? 'APPROVED' : 'REJECTED';
  const passed = check(response, {
    'approval decision returned success': (item) => item.status === 200 || item.status === 201,
    'approval has expected status': () => body?.status === expectedStatus,
    'approval was decided by approver': () => Boolean(body?.decidedBy),
  });
  decisionSuccess.add(passed, { decision });
  console.log(`APPROVAL_DECIDED marker=${marker} id=${approval.id} decision=${decision}`);
}
