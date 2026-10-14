import pg from 'pg';

import { createPostgresClientConfig } from './postgres-client-config.mjs';

process.loadEnvFile('.env');

const supportedConnectors = new Set([
  'http_basic',
  'demo_cookie_proxy',
  'grafana_basic_proxy',
  'form_cookie_proxy',
  'postgres_broker',
]);

const { Client } = pg;
const database = new Client(createPostgresClientConfig());

await database.connect();

try {
  const resourceResult = await database.query(
    `SELECT resource.code,
            reference.id AS credential_reference_id,
            reference.label AS credential_label,
            resource.connector_type,
            resource.connector_profile_code,
            resource.connector_config,
            resource.target_url,
            resource.session_ttl_seconds,
            count(compatible.id)::integer AS compatible_account_count
       FROM resources AS resource
       JOIN credential_references AS reference
         ON reference.id = resource.credential_reference_id
        AND reference.active = true
       LEFT JOIN credential_references AS compatible
         ON compatible.active = true
        AND compatible.connector_type = resource.connector_type
        AND compatible.target_url = resource.target_url
      WHERE resource.active = true
      GROUP BY resource.code, reference.id, reference.label,
               resource.connector_type, resource.connector_profile_code,
               resource.connector_config, resource.target_url,
               resource.session_ttl_seconds
      ORDER BY resource.code`,
  );

  if (resourceResult.rows.length === 0) {
    throw new Error('The active resource catalog is empty');
  }

  const postgresAssignmentResult = await database.query(
    `SELECT policy.username,
            reference.owner_username,
            reference.label AS credential_label,
            reference.active
       FROM user_resource_access_policies AS policy
       LEFT JOIN credential_references AS reference
         ON reference.id = policy.credential_reference_id
      WHERE policy.resource_code = 'postgres-demo'
      ORDER BY policy.username`,
  );

  const checks = resourceResult.rows.map((resource) => {
    const valid =
      supportedConnectors.has(resource.connector_type) &&
      typeof resource.connector_profile_code === 'string' &&
      resource.connector_config !== null &&
      typeof resource.connector_config === 'object' &&
      !Array.isArray(resource.connector_config) &&
      typeof resource.target_url === 'string' &&
      resource.target_url.length > 0 &&
      Number.isInteger(resource.session_ttl_seconds) &&
      resource.session_ttl_seconds >= 0 &&
      resource.session_ttl_seconds <= 86_400 &&
      (resource.session_ttl_seconds === 0 ||
        resource.session_ttl_seconds >= 60) &&
      resource.compatible_account_count > 0;

    return {
      resource: resource.code,
      credentialReferenceId: resource.credential_reference_id,
      compatibleAccounts: resource.compatible_account_count,
      status: valid ? 'ready' : 'invalid_connector_metadata',
    };
  });
  const postgresAssignments = postgresAssignmentResult.rows.map(
    (assignment) => ({
      username: assignment.username,
      ownerUsername: assignment.owner_username,
      credentialLabel: assignment.credential_label,
      status:
        assignment.active === true &&
        assignment.owner_username === assignment.username
          ? 'personal_account_assigned'
          : 'invalid_personal_account_assignment',
    }),
  );

  process.stdout.write(
    `${JSON.stringify(
      {
        activeResources: checks.length,
        checks,
        postgresAssignments,
        secretValuesPrinted: false,
        vaultAuthentication: 'delegated_to_running_backend',
      },
      null,
      2,
    )}\n`,
  );

  const failed = checks.filter((check) => check.status !== 'ready');
  const failedPostgresAssignments = postgresAssignments.filter(
    (assignment) => assignment.status !== 'personal_account_assigned',
  );
  if (failed.length > 0 || failedPostgresAssignments.length > 0) {
    throw new Error(
      `Resource catalog consistency failed for ${failed.length} resource(s) and ${failedPostgresAssignments.length} PostgreSQL assignment(s)`,
    );
  }
} finally {
  await database.end();
}
