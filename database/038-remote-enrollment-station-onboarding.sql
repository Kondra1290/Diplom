BEGIN;

CREATE TABLE IF NOT EXISTS enrollment_station_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name varchar(128) NOT NULL,
  host_name varchar(255) NOT NULL,
  description varchar(500),
  status varchar(40) NOT NULL DEFAULT 'PENDING_APPROVAL',
  requested_by varchar(128) NOT NULL,
  requested_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  requested_validity_days integer NOT NULL DEFAULT 365,
  decided_by varchar(128),
  decided_at timestamptz,
  decision_comment varchar(1000),
  bootstrap_token_hash varchar(128),
  bootstrap_expires_at timestamptz,
  bootstrap_attempts integer NOT NULL DEFAULT 0,
  csr_pem text,
  public_key_fingerprint varchar(128),
  certificate_pem text,
  certificate_chain_pem text,
  certificate_serial varchar(256),
  certificate_fingerprint varchar(128),
  certificate_not_after timestamptz,
  proof_challenge_hash varchar(128),
  proof_expires_at timestamptz,
  station_id uuid REFERENCES enrollment_stations(id),
  completed_at timestamptz,
  failure_code varchar(128),
  failure_message varchar(500),
  CONSTRAINT chk_enrollment_station_request_status CHECK (
    status IN (
      'PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'BOOTSTRAP_READY',
      'CSR_RECEIVED', 'CERTIFICATE_ISSUED', 'ACTIVE', 'CANCELLED',
      'EXPIRED', 'FAILED'
    )
  ),
  CONSTRAINT chk_enrollment_station_request_validity CHECK (
    requested_validity_days BETWEEN 1 AND 825
  ),
  CONSTRAINT chk_enrollment_station_bootstrap_attempts CHECK (
    bootstrap_attempts BETWEEN 0 AND 5
  )
);

CREATE INDEX IF NOT EXISTS idx_enrollment_station_request_status
  ON enrollment_station_requests(status, requested_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS uq_enrollment_station_request_open_name
  ON enrollment_station_requests(lower(name))
  WHERE status IN (
    'PENDING_APPROVAL', 'APPROVED', 'BOOTSTRAP_READY', 'CSR_RECEIVED',
    'CERTIFICATE_ISSUED'
  );

CREATE UNIQUE INDEX IF NOT EXISTS uq_enrollment_station_request_open_host
  ON enrollment_station_requests(lower(host_name))
  WHERE status IN (
    'PENDING_APPROVAL', 'APPROVED', 'BOOTSTRAP_READY', 'CSR_RECEIVED',
    'CERTIFICATE_ISSUED'
  );

COMMIT;
