BEGIN;

UPDATE token_enrollment_requests
   SET status = 'CANCELLED',
       completed_at = COALESCE(completed_at, now()),
       failure_code = 'FEATURE_REMOVED',
       failure_message = 'Тестовая перепривязка аппаратного токена удалена из проекта',
       enrollment_secret_hash = NULL,
       enrollment_secret_expires_at = NULL,
       enrollment_secret_consumed_at = COALESCE(enrollment_secret_consumed_at, now()),
       enrollment_run_secret_hash = NULL,
       enrollment_run_expires_at = NULL
 WHERE test_rebind_source_certificate_serial IS NOT NULL
   AND status IN (
     'PENDING_APPROVAL',
     'APPROVED',
     'READY_FOR_ENROLLMENT',
     'CSR_RECEIVED',
     'CERTIFICATE_ISSUED'
   );

DROP INDEX IF EXISTS uq_token_test_rebind_open_source;

ALTER TABLE token_enrollment_requests
  DROP COLUMN IF EXISTS test_rebind_source_snapshot,
  DROP COLUMN IF EXISTS test_rebind_source_device_serial,
  DROP COLUMN IF EXISTS test_rebind_source_certificate_serial,
  DROP COLUMN IF EXISTS test_rebind_source_owner,
  DROP COLUMN IF EXISTS test_rebind_source_id;

COMMIT;
