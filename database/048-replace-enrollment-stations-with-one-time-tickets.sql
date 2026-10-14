BEGIN;

ALTER TABLE token_enrollment_requests
  ADD COLUMN IF NOT EXISTS enrollment_secret_hash varchar(128),
  ADD COLUMN IF NOT EXISTS enrollment_secret_expires_at timestamptz,
  ADD COLUMN IF NOT EXISTS enrollment_secret_attempts integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS enrollment_secret_consumed_at timestamptz;

ALTER TABLE token_enrollment_requests
  ADD CONSTRAINT chk_token_enrollment_secret_attempts
  CHECK (enrollment_secret_attempts BETWEEN 0 AND 5);

UPDATE token_enrollment_requests
SET status = 'APPROVED',
    enrollment_secret_consumed_at = now()
WHERE status = 'READY_FOR_ENROLLMENT';

ALTER TABLE hardware_tokens
  ADD COLUMN IF NOT EXISTS certificate_pem text,
  ADD COLUMN IF NOT EXISTS certificate_chain_pem text,
  ADD COLUMN IF NOT EXISTS setup_challenge_hash varchar(128),
  ADD COLUMN IF NOT EXISTS setup_challenge_expires_at timestamptz;

UPDATE hardware_tokens token
SET certificate_pem = request.certificate_pem,
    certificate_chain_pem = COALESCE(request.certificate_chain_pem, '')
FROM token_enrollment_requests request
WHERE request.token_id = token.id
  AND token.certificate_pem IS NULL;

-- The legacy station tables and foreign-key columns are intentionally retained
-- as read-only historical data. No active entity, controller, guard or agent
-- uses them after this migration. A later retention migration may archive them
-- after the organization's audit-retention period has elapsed.

COMMIT;
