BEGIN;

ALTER TABLE token_enrollment_requests
  ADD COLUMN IF NOT EXISTS test_rebind_source_id uuid REFERENCES hardware_tokens(id),
  ADD COLUMN IF NOT EXISTS test_rebind_source_owner varchar(64),
  ADD COLUMN IF NOT EXISTS test_rebind_source_certificate_serial varchar(256),
  ADD COLUMN IF NOT EXISTS test_rebind_source_device_serial varchar(256);

CREATE UNIQUE INDEX IF NOT EXISTS uq_token_test_rebind_open_source
  ON token_enrollment_requests(test_rebind_source_certificate_serial)
  WHERE test_rebind_source_certificate_serial IS NOT NULL
    AND status IN (
      'PENDING_APPROVAL', 'APPROVED', 'READY_FOR_ENROLLMENT', 'CSR_RECEIVED',
      'CERTIFICATE_ISSUED', 'FIRST_USE_PENDING'
    );

COMMIT;
