import http from 'k6/http';
import { check, fail, sleep } from 'k6';
import { Counter, Rate, Trend } from 'k6/metrics';

const targetUrl = __ENV.TARGET_URL || 'https://diplom.demo.test:3000';
const certificatePath = __ENV.CLIENT_CERT || '/opt/lightweight-pam-loadtest/certs/petrov-cert.pem';
const keyPath = __ENV.CLIENT_KEY || '/opt/lightweight-pam-loadtest/certs/petrov-key.pem';
const virtualUsers = Number(__ENV.VUS || 1);
const iterations = Number(__ENV.ITERATIONS || 1);
const probeConnector = (__ENV.PROBE_CONNECTOR || 'true').toLowerCase() !== 'false';
const testUsername = (__ENV.TEST_USERNAME || 'single-certificate-user').trim();
const startDelaySeconds = Number(__ENV.START_DELAY_SECONDS || 0);

if (virtualUsers !== 1 && (__ENV.ALLOW_SHARED_CERTIFICATE || 'false').toLowerCase() !== 'true') {
  throw new Error(
    'access-session requires VUS=1 for one client certificate. Use run-multi-user-access-test.sh for concurrent users.',
  );
}

const accessRequestDuration = new Trend('pam_access_request_duration', true);
const connectorOpenDuration = new Trend('pam_connector_open_duration', true);
const sessionCloseDuration = new Trend('pam_session_close_duration', true);
const sessionSuccess = new Rate('pam_session_success');
const sessionsOpened = new Counter('pam_sessions_opened');
const sessionsClosed = new Counter('pam_sessions_closed');

export const options = {
  scenarios: {
    access_session: {
      executor: 'shared-iterations',
      vus: virtualUsers,
      iterations,
      maxDuration: __ENV.MAX_DURATION || '5m',
      gracefulStop: '10s',
    },
  },
  tlsAuth: [{ cert: open(certificatePath), key: open(keyPath) }],
  tlsVersion: { min: 'tls1.2', max: 'tls1.2' },
  thresholds: {
    checks: ['rate>0.99'],
    pam_session_success: ['rate>0.99'],
    pam_access_request_duration: ['p(95)<3000', 'p(99)<5000'],
    pam_connector_open_duration: ['p(95)<3000', 'p(99)<5000'],
    pam_session_close_duration: ['p(95)<1000', 'p(99)<2000'],
  },
  userAgent: 'Lightweight-PAM-k6/access-session',
  tags: { test_user: testUsername },
};

export function setup() {
  if (startDelaySeconds > 0) sleep(startDelaySeconds);
}

function json(response) {
  try {
    return response.json();
  } catch {
    return undefined;
  }
}

function selectResource() {
  const response = http.get(`${targetUrl}/resources`, {
    tags: { endpoint: 'resources-for-session', test_user: testUsername },
  });
  const body = json(response);
  const valid = check(response, {
    'resource catalogue returned 200': (item) => item.status === 200,
    'resource catalogue is an array': () => Array.isArray(body),
  });
  if (!valid || !Array.isArray(body)) fail('Resource catalogue is unavailable');

  const requestedCode = (__ENV.RESOURCE_CODE || '').trim();
  const resource = requestedCode
    ? body.find((item) => item.code === requestedCode)
    : body.find(
        (item) =>
          item.availableNow === true &&
          item.approvalRequired !== true &&
          !['UNREACHABLE', 'TIMEOUT', 'TLS_FAILED', 'AUTH_FAILED', 'CONFIGURATION_ERROR'].includes(
            item.operationalStatus,
          ),
      );

  if (!resource) {
    fail(
      requestedCode
        ? `Resource ${requestedCode} is absent from the user catalogue`
        : 'No available resource without approval was found; set RESOURCE_CODE explicitly',
    );
  }
  if (resource.approvalRequired) {
    fail(`Resource ${resource.code} requires approval; use the approval workflow`);
  }
  return resource;
}

export default function () {
  const resource = selectResource();
  const create = http.post(
    `${targetUrl}/access/request`,
    JSON.stringify({
      resource: resource.code,
      action: 'open_session',
      justification: `k6 access-session ${__ENV.TEST_RUN_ID || 'manual'}`,
    }),
    {
      headers: { 'Content-Type': 'application/json' },
      tags: { endpoint: 'access-request', resource: resource.code, test_user: testUsername },
      timeout: __ENV.REQUEST_TIMEOUT || '15s',
    },
  );
  accessRequestDuration.add(create.timings.duration, { resource: resource.code });
  const created = json(create);
  const opened = check(create, {
    'access request returned success': (item) => item.status === 200 || item.status === 201,
    'access was allowed': () => created?.allowed === true,
    'session identifier was returned': () => Boolean(created?.session?.sessionId),
    'launch URL was returned': () => Boolean(created?.session?.launchUrl),
  });
  if (!opened || !created?.session?.sessionId) {
    sessionSuccess.add(false, { resource: resource.code });
    return;
  }

  const sessionId = created.session.sessionId;
    sessionsOpened.add(1, { resource: resource.code, test_user: testUsername });
  let successful = true;

  if (probeConnector && created.session.launchUrl) {
    const launch = http.get(`${targetUrl}${created.session.launchUrl}`, {
      redirects: 3,
      tags: { endpoint: 'connector-launch', resource: resource.code, test_user: testUsername },
      timeout: __ENV.REQUEST_TIMEOUT || '15s',
    });
    connectorOpenDuration.add(launch.timings.duration, { resource: resource.code });
    successful =
      check(launch, {
        'connector returned a usable response': (item) => item.status >= 200 && item.status < 400,
      }) && successful;
  }

  const sessions = http.get(`${targetUrl}/access/sessions`, {
    tags: { endpoint: 'session-list', resource: resource.code, test_user: testUsername },
  });
  const active = json(sessions);
  successful =
    check(sessions, {
      'session list returned 200': (item) => item.status === 200,
      'created session is active': () =>
        Array.isArray(active) && active.some((item) => item.session?.sessionId === sessionId),
    }) && successful;

  const close = http.del(`${targetUrl}/access/sessions/${sessionId}`, null, {
    tags: { endpoint: 'session-close', resource: resource.code, test_user: testUsername },
    timeout: __ENV.REQUEST_TIMEOUT || '15s',
  });
  sessionCloseDuration.add(close.timings.duration, { resource: resource.code });
  const closed = check(close, {
    'session close returned 204': (item) => item.status === 204,
  });
  if (closed) sessionsClosed.add(1, { resource: resource.code, test_user: testUsername });
  sessionSuccess.add(successful && closed, { resource: resource.code, test_user: testUsername });
  sleep(Number(__ENV.THINK_TIME_SECONDS || 1));
}
