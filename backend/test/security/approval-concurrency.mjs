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

const result = createResult('approval-concurrency');
const settings = securityTestSettings();
const [administrator, approver, requester] = await Promise.all([
  createSecurityClient('admin1'),
  createSecurityClient('approver1'),
  createSecurityClient('testuser1'),
]);

const [resourcesResponse, usersResponse] = await Promise.all([
  administrator.request('/admin/resources'),
  administrator.request('/admin/users'),
]);
const fixtureResource = Array.isArray(resourcesResponse.body)
  ? resourcesResponse.body.find(
      (resource) => resource?.code === settings.approvalResource,
    )
  : undefined;
const fixtureUser = Array.isArray(usersResponse.body)
  ? usersResponse.body.find((user) => user?.username === requester.username)
  : undefined;
const fixtureAssignment = fixtureUser?.resourceAccesses?.find(
  (assignment) => assignment?.resourceCode === settings.approvalResource,
);

result.check('approval resource fixture exists', Boolean(fixtureResource), {
  resource: settings.approvalResource,
});
result.check(
  'approval requester is assigned to the resource fixture',
  Boolean(fixtureAssignment),
  { username: requester.username, resource: settings.approvalResource },
);

let resourcePrepared = false;
let userPrepared = false;

async function createPendingApproval(label) {
  const response = await requester.request('/access/request', {
    method: 'POST',
    body: {
      resource: settings.approvalResource,
      action: 'open_session',
      justification: `Security concurrency test: ${label}`,
    },
  });
  result.record(`create-${label}`, responseSummary(response));
  const approvalId = response.body?.approval?.id;
  result.check(
    `${label}: request enters pending approval`,
    response.status === 201 &&
      response.body?.pendingApproval === true &&
      typeof approvalId === 'string',
    { actualStatus: response.status },
  );
  return approvalId;
}

try {
  if (fixtureResource && fixtureAssignment) {
    const resourcePreparation = await administrator.request(
      `/admin/resources/${encodeURIComponent(settings.approvalResource)}`,
      {
        method: 'PATCH',
        body: resourceAccessPatch(fixtureResource, true),
      },
    );
    result.record(
      'approval-resource-preparation',
      responseSummary(resourcePreparation),
    );
    resourcePrepared = resourcePreparation.status === 200;
    result.check(
      'resource fixture temporarily requires approval at test time',
      resourcePrepared,
      { actualStatus: resourcePreparation.status },
    );

    const userPreparation = await administrator.request(
      `/admin/users/${encodeURIComponent(requester.username)}/access`,
      {
        method: 'PATCH',
        body: userAccessPayload(fixtureUser, settings.approvalResource, true),
      },
    );
    result.record(
      'approval-user-preparation',
      responseSummary(userPreparation),
    );
    userPrepared = userPreparation.status === 200;
    result.check(
      'approval requester is temporarily available at test time',
      userPrepared,
      { actualStatus: userPreparation.status },
    );
  }

  const firstApprovalId =
    resourcePrepared && userPrepared
      ? await createPendingApproval('double-approve')
      : undefined;
  if (firstApprovalId) {
    const responses = await Promise.all([
      approver.request(
        `/approver/access-approvals/${firstApprovalId}/approve`,
        {
          method: 'POST',
          body: { comment: 'Concurrent approval A' },
        },
      ),
      approver.request(
        `/approver/access-approvals/${firstApprovalId}/approve`,
        {
          method: 'POST',
          body: { comment: 'Concurrent approval B' },
        },
      ),
    ]);
    result.record('double-approve-responses', responses.map(responseSummary));
    const statuses = responses.map((response) => response.status).sort();
    result.check(
      'two simultaneous approvals produce one success and one conflict',
      statuses.length === 2 && statuses[0] === 201 && statuses[1] === 409,
      { statuses },
    );

    const activations = await Promise.all([
      requester.request('/access/request', {
        method: 'POST',
        body: {
          resource: settings.approvalResource,
          action: 'open_session',
          approvalId: firstApprovalId,
        },
      }),
      requester.request('/access/request', {
        method: 'POST',
        body: {
          resource: settings.approvalResource,
          action: 'open_session',
          approvalId: firstApprovalId,
        },
      }),
    ]);
    result.record('double-consume-responses', activations.map(responseSummary));
    const successfulActivations = activations.filter(
      (response) =>
        response.status === 201 &&
        response.body?.allowed === true &&
        typeof response.body?.session?.sessionId === 'string',
    );
    result.check(
      'one approval creates no more than one target session',
      successfulActivations.length <= 1,
      { successfulActivations: successfulActivations.length },
    );
    result.check(
      'second approval consumption is rejected as a conflict',
      activations.some((response) => response.status === 409),
      { statuses: activations.map((response) => response.status) },
    );

    for (const activation of successfulActivations) {
      await requester.request(
        `/access/sessions/${activation.body.session.sessionId}`,
        { method: 'DELETE' },
      );
    }

    const repeated = await requester.request('/access/request', {
      method: 'POST',
      body: {
        resource: settings.approvalResource,
        action: 'open_session',
        approvalId: firstApprovalId,
      },
    });
    result.record('repeated-consume', responseSummary(repeated));
    result.check(
      'CONSUMED approval cannot be reused',
      repeated.status === 409,
      {
        actualStatus: repeated.status,
      },
    );
  }

  const secondApprovalId =
    resourcePrepared && userPrepared
      ? await createPendingApproval('approve-versus-reject')
      : undefined;
  if (secondApprovalId) {
    const responses = await Promise.all([
      approver.request(
        `/approver/access-approvals/${secondApprovalId}/approve`,
        {
          method: 'POST',
          body: { comment: 'Concurrent approve' },
        },
      ),
      approver.request(
        `/approver/access-approvals/${secondApprovalId}/reject`,
        {
          method: 'POST',
          body: { comment: 'Concurrent reject' },
        },
      ),
    ]);
    result.record('approve-reject-responses', responses.map(responseSummary));
    const successCount = responses.filter(
      (response) => response.status === 201,
    ).length;
    const conflictCount = responses.filter(
      (response) => response.status === 409,
    ).length;
    result.check(
      'approve/reject race has exactly one state transition',
      successCount === 1 && conflictCount === 1,
      { statuses: responses.map((response) => response.status) },
    );
  }
} finally {
  if (userPrepared) {
    const restoredUser = await administrator.request(
      `/admin/users/${encodeURIComponent(requester.username)}/access`,
      {
        method: 'PATCH',
        body: userAccessPayload(fixtureUser, settings.approvalResource),
      },
    );
    result.record('approval-user-restoration', responseSummary(restoredUser));
    result.check(
      'approval requester fixture is restored',
      restoredUser.status === 200,
      {
        actualStatus: restoredUser.status,
      },
    );
  }
  if (resourcePrepared) {
    const restoredResource = await administrator.request(
      `/admin/resources/${encodeURIComponent(settings.approvalResource)}`,
      { method: 'PATCH', body: resourceRestorePatch(fixtureResource) },
    );
    result.record(
      'approval-resource-restoration',
      responseSummary(restoredResource),
    );
    result.check(
      'approval resource fixture is restored',
      restoredResource.status === 200,
      {
        actualStatus: restoredResource.status,
      },
    );
  }
}

const resources = await administrator.request('/admin/resources');
result.record('critical-resource-list', responseSummary(resources));
const criticalResource = Array.isArray(resources.body)
  ? resources.body.find((resource) => resource?.criticalResource === true)
  : undefined;
if (criticalResource?.code) {
  const disableApproval = await administrator.request(
    `/admin/resources/${encodeURIComponent(criticalResource.code)}`,
    { method: 'PATCH', body: { approvalRequired: false } },
  );
  result.record(
    'critical-resource-disable-approval',
    responseSummary(disableApproval),
  );
  result.check(
    'approval cannot be disabled for a critical resource',
    [403, 409].includes(disableApproval.status),
    { actualStatus: disableApproval.status, resource: criticalResource.code },
  );
} else {
  result.check('a critical resource fixture exists', false, {
    reason: 'Create at least one critical resource before the live test',
  });
}

await finishResult(result);
