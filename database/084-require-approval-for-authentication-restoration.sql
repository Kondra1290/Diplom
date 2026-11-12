BEGIN;

ALTER TABLE client_certificate_action_requests
  DROP CONSTRAINT IF EXISTS chk_client_certificate_action;

ALTER TABLE client_certificate_action_requests
  ADD CONSTRAINT chk_client_certificate_action CHECK (
    action IN ('SUSPEND', 'RESTORE', 'REVOKE')
  );

ALTER TABLE hardware_token_action_requests
  DROP CONSTRAINT IF EXISTS chk_hardware_token_action;

ALTER TABLE hardware_token_action_requests
  ADD CONSTRAINT chk_hardware_token_action CHECK (
    action IN ('SUSPEND', 'RESTORE', 'REVOKE')
  );

COMMIT;
