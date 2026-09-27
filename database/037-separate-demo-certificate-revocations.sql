BEGIN;

ALTER TABLE revoked_client_certificates
  RENAME TO demo_client_certificate_revocations;

ALTER INDEX IF EXISTS idx_revoked_client_certificates_active
  RENAME TO idx_demo_client_certificate_revocations_active;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1
      FROM pg_constraint
     WHERE conname = 'chk_revoked_client_certificates_lifecycle_status'
       AND conrelid = 'demo_client_certificate_revocations'::regclass
  ) THEN
    ALTER TABLE demo_client_certificate_revocations
      RENAME CONSTRAINT chk_revoked_client_certificates_lifecycle_status
      TO chk_demo_client_certificate_revocations_lifecycle_status;
  END IF;
END;
$$;

-- Before this migration, hardware-token suspension and revocation were also
-- mirrored into the generic local revocation table. Hardware-token status is
-- now authoritative in hardware_tokens, so those legacy mirror rows must not
-- remain in the software-certificate demonstration registry.
DELETE FROM demo_client_certificate_revocations AS demo
USING hardware_tokens AS token
WHERE demo.serial_number = token.certificate_serial;

COMMENT ON TABLE demo_client_certificate_revocations IS
  'Project-local revocation state for software certificates used only by the diploma demonstration mode.';

COMMIT;
