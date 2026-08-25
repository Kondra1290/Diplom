BEGIN;

WITH test_account AS (
  SELECT credential_reference_id
    FROM resources
   WHERE code = 'test-app'
)
INSERT INTO managed_account_dependencies (
  credential_reference_id,
  dependency_type,
  target,
  enabled,
  verification_status
)
SELECT
  credential_reference_id,
  'demo_resource_password_consumer',
  'https://192.168.56.11:8443/dependencies/test-app-consumer/',
  true,
  'UNKNOWN'
FROM test_account
ON CONFLICT (credential_reference_id, dependency_type, target)
DO UPDATE SET enabled = true, updated_at = now();

UPDATE credential_references AS reference
   SET account_type = 'SERVICE_DEPENDENT',
       dependency_mode = 'REGISTERED',
       rotation_enabled = true,
       next_rotation_at = COALESCE(
         reference.next_rotation_at,
         now() + make_interval(secs => reference.rotation_interval_seconds)
       ),
       updated_at = now()
 WHERE reference.id = (
   SELECT credential_reference_id
     FROM resources
    WHERE code = 'test-app'
 );

COMMIT;

