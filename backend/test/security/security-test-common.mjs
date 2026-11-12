import { mkdir, readFile, writeFile } from 'node:fs/promises';
import https from 'node:https';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const testDirectory = dirname(fileURLToPath(import.meta.url));
export const backendRoot = resolve(testDirectory, '..', '..');
export const projectRoot = resolve(backendRoot, '..');

const defaultBaseUrl = 'https://diplom.demo.test:3000';
const defaultPfxPassword = '12345678';

export function securityTestSettings() {
  const runId =
    process.env.SECURITY_TEST_RUN_ID ??
    new Date()
      .toISOString()
      .replace(/[-:]/g, '')
      .replace(/\.\d{3}Z$/, 'Z');

  return {
    baseUrl: new URL(process.env.SECURITY_TEST_BASE_URL ?? defaultBaseUrl),
    pfxPassword: process.env.SECURITY_TEST_PFX_PASSWORD ?? defaultPfxPassword,
    pfxDirectory: resolve(
      process.env.SECURITY_TEST_PFX_DIRECTORY ??
        resolve(backendRoot, 'certs', 'testing'),
    ),
    caPath: resolve(
      process.env.SECURITY_TEST_SERVER_CA ??
        resolve(backendRoot, 'certs', 'ca-cert.pem'),
    ),
    reportDirectory: resolve(
      process.env.SECURITY_TEST_REPORT_DIRECTORY ??
        resolve(projectRoot, 'reports', 'security', runId),
    ),
    runId,
    accessResource: process.env.SECURITY_TEST_ACCESS_RESOURCE ?? 'grafana',
    approvalResource: process.env.SECURITY_TEST_APPROVAL_RESOURCE ?? 'grafana',
  };
}

export const allWeekdays = [
  'Monday',
  'Tuesday',
  'Wednesday',
  'Thursday',
  'Friday',
  'Saturday',
  'Sunday',
];

export function resourceAccessPatch(resource, approvalRequired) {
  return {
    approvalRequired,
    accessTimezone: 'Europe/Moscow',
    accessStartHour: 0,
    accessEndHour: 24,
    accessAllowedWeekdays: allWeekdays,
  };
}

export function resourceRestorePatch(resource) {
  return {
    approvalRequired: resource.approvalRequired,
    accessTimezone: resource.accessTimezone,
    accessStartHour: resource.accessStartHour,
    accessEndHour: resource.accessEndHour,
    accessAllowedWeekdays: resource.accessAllowedWeekdays,
  };
}

export function userAccessPayload(user, resourceCode, temporary = false) {
  return {
    systemAdministrator: user.canManageSystem === true,
    resourceAccesses: (user.resourceAccesses ?? []).map((assignment) => ({
      resourceCode: assignment.resourceCode,
      credentialReferenceId: assignment.credentialReferenceId,
      accessLevel: assignment.accessLevel,
      accessPolicy:
        temporary && assignment.resourceCode === resourceCode
          ? {
              ...assignment.accessPolicy,
              timezone: 'Europe/Moscow',
              startHour: 0,
              endHour: 24,
              allowedWeekdays: allWeekdays,
            }
          : assignment.accessPolicy,
    })),
  };
}

export async function createSecurityClient(username) {
  const settings = securityTestSettings();
  const pfxPath = resolve(settings.pfxDirectory, `${username}-testing.pfx`);
  const [pfx, ca] = await Promise.all([
    readFile(pfxPath),
    readFile(settings.caPath),
  ]);

  return {
    username,
    async request(path, options = {}) {
      return request({
        baseUrl: settings.baseUrl,
        ca,
        pfx,
        passphrase: settings.pfxPassword,
        path,
        ...options,
      });
    },
  };
}

export async function request({
  baseUrl,
  ca,
  pfx,
  passphrase,
  path,
  method = 'GET',
  body,
  headers = {},
}) {
  const url = new URL(path, baseUrl);
  const payload = body === undefined ? undefined : JSON.stringify(body);
  const startedAt = Date.now();

  return new Promise((resolveRequest, rejectRequest) => {
    const requestHeaders = {
      accept: 'application/json',
      ...headers,
    };
    if (payload !== undefined) {
      requestHeaders['content-type'] = 'application/json';
      requestHeaders['content-length'] = Buffer.byteLength(payload);
    }

    const outgoing = https.request(
      url,
      {
        method,
        ca,
        pfx,
        passphrase,
        rejectUnauthorized: true,
        headers: requestHeaders,
      },
      (incoming) => {
        const chunks = [];
        incoming.on('data', (chunk) => chunks.push(chunk));
        incoming.on('end', () => {
          const rawBody = Buffer.concat(chunks).toString('utf8');
          const contentType = String(incoming.headers['content-type'] ?? '');
          let parsedBody = rawBody;
          if (rawBody && contentType.includes('application/json')) {
            try {
              parsedBody = JSON.parse(rawBody);
            } catch {
              parsedBody = rawBody;
            }
          }

          resolveRequest({
            status: incoming.statusCode ?? 0,
            headers: incoming.headers,
            body: parsedBody,
            rawBody,
            durationMs: Date.now() - startedAt,
          });
        });
      },
    );

    outgoing.on('error', rejectRequest);
    if (payload !== undefined) outgoing.write(payload);
    outgoing.end();
  });
}

export function createResult(scenario) {
  const settings = securityTestSettings();
  const checks = [];
  const evidence = [];

  return {
    scenario,
    runId: settings.runId,
    startedAt: new Date().toISOString(),
    settings: {
      baseUrl: settings.baseUrl.origin,
      accessResource: settings.accessResource,
      approvalResource: settings.approvalResource,
    },
    checks,
    evidence,
    check(name, passed, details = {}) {
      checks.push({ name, passed: Boolean(passed), ...details });
      return Boolean(passed);
    },
    record(name, value) {
      evidence.push({ name, value: redactEvidence(value) });
    },
  };
}

export async function finishResult(result) {
  const settings = securityTestSettings();
  result.finishedAt = new Date().toISOString();
  result.passed = result.checks.every((check) => check.passed);
  await mkdir(settings.reportDirectory, { recursive: true });
  const path = resolve(settings.reportDirectory, `${result.scenario}.json`);
  await writeFile(path, `${JSON.stringify(result, null, 2)}\n`, 'utf8');
  console.log(JSON.stringify({ report: path, passed: result.passed }, null, 2));
  if (!result.passed) process.exitCode = 1;
  return path;
}

export function responseSummary(response) {
  return {
    status: response.status,
    durationMs: response.durationMs,
    body: redactEvidence(response.body),
  };
}

export function cookieFromResponse(response, name) {
  const values = response.headers['set-cookie'] ?? [];
  for (const value of values) {
    const firstPart = value.split(';', 1)[0];
    const separator = firstPart.indexOf('=');
    if (separator < 0) continue;
    if (firstPart.slice(0, separator) === name) {
      return firstPart.slice(separator + 1);
    }
  }
  return undefined;
}

function redactEvidence(value) {
  if (typeof value === 'string') {
    if (value.length > 2_000) return `${value.slice(0, 2_000)}…`;
    return value;
  }
  if (Array.isArray(value)) return value.map(redactEvidence);
  if (!value || typeof value !== 'object') return value;

  const result = {};
  for (const [key, item] of Object.entries(value)) {
    if (
      /password|passphrase|private.?key|cookie|session.?token|vault.?token/i.test(
        key,
      )
    ) {
      result[key] = '<redacted>';
    } else {
      result[key] = redactEvidence(item);
    }
  }
  return result;
}
