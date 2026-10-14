BEGIN;

ALTER TABLE token_enrollment_requests
  ADD COLUMN IF NOT EXISTS enrollment_run_secret_hash varchar(128),
  ADD COLUMN IF NOT EXISTS enrollment_run_expires_at timestamptz,
  ADD COLUMN IF NOT EXISTS enrollment_run_claimed_at timestamptz;

CREATE TABLE IF NOT EXISTS hardware_token_certificate_quarantine (
  certificate_serial varchar(256) PRIMARY KEY,
  enrollment_request_id uuid NOT NULL REFERENCES token_enrollment_requests(id),
  owner_username varchar(64) NOT NULL,
  quarantined_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_hardware_token_certificate_quarantine_request
  ON hardware_token_certificate_quarantine(enrollment_request_id);

-- Previously issued tickets remain valid as bootstrap tickets. A run secret is
-- created only when a downloaded script claims its ticket for the first time.

COMMIT;
