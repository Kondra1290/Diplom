import { randomUUID } from 'node:crypto';

import {
  createResult,
  createSecurityClient,
  finishResult,
  resourceAccessPatch,
  resourceRestorePatch,
  responseSummary,
  securityTestSettings,
  userAccessPayload,
} from './security-test-common.mjs';

const result = createResult('authorization-idor');
const settings = securityTestSettings();
const [administrator, approver, owner, foreignUser] = await Promise.all([
  createSecurityClient('admin1'),
  createSecurityClient('approver1'),
  createSecurityClient('testuser1'),
  createSecurityClient('testuser2'),
]);

for (const client of [administrator, approver, owner, foreignUser]) {
  const identity = await client.request('/ldap/me');
  result.record(`identity-${client.username}`, responseSummary(identity));
  result.check(
    `${client.username}: certificate resolves to the expected identity`,
    identity.status === 200 && identity.body?.username === client.username,
    { actualStatus: identity.status, actualUsername: identity.body?.username },
  );
}

const roleMatrix = [
  [owner, '/admin/users', [403]],
  [owner, '/admin/resources', [403]],
  [owner, '/admin/demo-client-certificates', [403]],
  [owner, '/admin/token-enrollments', [403]],
  [owner, '/admin/trusted-devices', [403]],
  [owner, '/admin/access-sessions', [403]],
  [owner, '/approver/access-approvals', [403]],
  [approver, '/admin/users', [403]],
  [administrator, '/approver/access-approvals', [403]],
];

for (const [client, path, expectedStatuses] of roleMatrix) {
  const response = await client.request(path);
  result.record(`role-${client.username}-${path}`, responseSummary(response));
  result.check(
    `${client.username} is denied ${path}`,
    expectedStatuses.includes(response.status),
    { expectedStatuses, actualStatus: response.status },
  );
}

const unknownApprovalId = randomUUID();
const administratorDecision = await administrator.request(
  `/approver/access-approvals/${unknownApprovalId}/approve`,
  { method: 'POST', body: {} },
);
result.record(
  'administrator-approver-decision',
  responseSummary(administratorDecision),
);
result.check(
  'administrator cannot act as an approver',
  administratorDecision.status === 403,
  { actualStatus: administratorDecision.status },
);

const [resourcesResponse, usersResponse] = await Promise.all([
  administrator.request('/admin/resources'),
  administrator.request('/admin/users'),
]);
const fixtureResource = Array.isArray(resourcesResponse.body)
  ? resourcesResponse.body.find(
      (resource) => resource?.code === settings.accessResource,
    )
  : undefined;
const fixtureUser = Array.isArray(usersResponse.body)
  ? usersResponse.body.find((user) => user?.username === owner.username)
  : undefined;
const fixtureAssignment = fixtureUser?.resourceAccesses?.find(
  (assignment) => assignment?.resourceCode === settings.accessResource,
);

result.check(
  'IDOR resource fixture exists and is non-critical',
  Boolean(fixtureResource) && fixtureResource?.criticalResource !== true,
  { resource: settings.accessResource },
);
result.check(
  'IDOR owner is assigned to the resource fixture',
  Boolean(fixtureAssignment),
  { username: owner.username, resource: settings.accessResource },
);

let resourcePrepared = false;
let userPrepared = false;
let sessionId;
try {
  if (
    fixtureResource &&
    fixtureAssignment &&
    fixtureResource.criticalResource !== true
  ) {
    const resourcePreparation = await administrator.request(
      `/admin/resources/${encodeURIComponent(settings.accessResource)}`,
      {
        method: 'PATCH',
        body: resourceAccessPatch(fixtureResource, false),
      },
    );
    result.record(
      'idor-resource-preparation',
      responseSummary(resourcePreparation),
    );
    resourcePrepared = resourcePreparation.status === 200;
    result.check(
      'IDOR resource fixture is temporarily available without approval',
      resourcePrepared,
      { actualStatus: resourcePreparation.status },
    );

    const userPreparation = await administrator.request(
      `/admin/users/${encodeURIComponent(owner.username)}/access`,
      {
        method: 'PATCH',
        body: userAccessPayload(fixtureUser, settings.accessResource, true),
      },
    );
    result.record('idor-user-preparation', responseSummary(userPreparation));
    userPrepared = userPreparation.status === 200;
    result.check(
      'IDOR user fixture is temporarily available at test time',
      userPrepared,
      { actualStatus: userPreparation.status },
    );
  }

  if (resourcePrepared && userPrepared) {
    const access = await owner.request('/access/request', {
      method: 'POST',
      body: {
        resource: settings.accessResource,
        action: 'open_session',
        justification: 'Security IDOR isolation test',
      },
    });
    result.record('owner-create-session', responseSummary(access));

    sessionId = access.body?.session?.sessionId;
    result.check(
      'IDOR fixture creates an immediate session',
      access.status === 201 && typeof sessionId === 'string',
      {
        actualStatus: access.status,
        reason: access.body?.message ?? access.body?.reason,
      },
    );
  }

  if (typeof sessionId === 'string') {
    const foreignList = await foreignUser.request('/access/sessions');
    const foreignContent = await foreignUser.request(
      `/access/sessions/${sessionId}/content`,
    );
    const foreignClose = await foreignUser.request(
      `/access/sessions/${sessionId}`,
      { method: 'DELETE' },
    );
    const ownerList = await owner.request('/access/sessions');

    result.record('foreign-session-list', responseSummary(foreignList));
    result.record('foreign-session-content', responseSummary(foreignContent));
    result.record('foreign-session-close', responseSummary(foreignClose));
    result.record('owner-session-list-after-idor', responseSummary(ownerList));

    const foreignSeesSession = Array.isArray(foreignList.body)
      ? foreignList.body.some((item) => item?.session?.sessionId === sessionId)
      : true;
    const ownerStillSeesSession = Array.isArray(ownerList.body)
      ? ownerList.body.some((item) => item?.session?.sessionId === sessionId)
      : false;

    result.check(
      'foreign user cannot enumerate the session',
      !foreignSeesSession,
    );
    result.check(
      'foreign session content is hidden',
      [403, 404].includes(foreignContent.status),
      {
        actualStatus: foreignContent.status,
      },
    );
    result.check(
      'foreign user cannot close the session',
      [403, 404].includes(foreignClose.status),
      {
        actualStatus: foreignClose.status,
      },
    );
    result.check(
      'failed foreign close does not change owner state',
      ownerStillSeesSession,
    );
  }
} finally {
  if (typeof sessionId === 'string') {
    const cleanup = await owner.request(`/access/sessions/${sessionId}`, {
      method: 'DELETE',
    });
    result.record('owner-session-cleanup', responseSummary(cleanup));
  }

  if (userPrepared) {
    const restoredUser = await administrator.request(
      `/admin/users/${encodeURIComponent(owner.username)}/access`,
      {
        method: 'PATCH',
        body: userAccessPayload(fixtureUser, settings.accessResource),
      },
    );
    result.record('idor-user-restoration', responseSummary(restoredUser));
    result.check('IDOR user fixture is restored', restoredUser.status === 200, {
      actualStatus: restoredUser.status,
    });
  }
  if (resourcePrepared) {
    const restoredResource = await administrator.request(
      `/admin/resources/${encodeURIComponent(settings.accessResource)}`,
      { method: 'PATCH', body: resourceRestorePatch(fixtureResource) },
    );
    result.record(
      'idor-resource-restoration',
      responseSummary(restoredResource),
    );
    result.check(
      'IDOR resource fixture is restored',
      restoredResource.status === 200,
      {
        actualStatus: restoredResource.status,
      },
    );
  }
}

const audit = await administrator.request(
  `/audit?limit=200&from=${encodeURIComponent(result.startedAt)}`,
);
result.record('audit-after-authorization-tests', responseSummary(audit));
result.check('administrator can inspect audit evidence', audit.status === 200, {
  actualStatus: audit.status,
});
const expectedDeniedActors = new Set([
  'admin1',
  'approver1',
  'testuser1',
  'testuser2',
]);
const denialEvidence = Array.isArray(audit.body)
  ? audit.body.filter(
      (entry) =>
        entry?.result === 'DENY' &&
        expectedDeniedActors.has(entry?.actorUsername),
    )
  : [];
result.check(
  'authorization denials are recorded in the audit log',
  denialEvidence.length > 0,
  { denialEvidenceCount: denialEvidence.length },
);
const serializedAudit = JSON.stringify(audit.body ?? '');
const forbiddenSecretPatterns = [
  /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/i,
  /pam_device_session=/i,
  /\bhvs\.[A-Za-z0-9_-]+/,
  /"(?:password|passphrase|sessionToken|vaultToken)"\s*:\s*"(?!<redacted>)[^"]+"/i,
];
result.check(
  'audit response contains no recognizable secret values',
  !forbiddenSecretPatterns.some((pattern) => pattern.test(serializedAudit)),
);

await finishResult(result);
