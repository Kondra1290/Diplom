BEGIN;

CREATE TABLE IF NOT EXISTS enrollment_stations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name varchar(128) NOT NULL,
  certificate_serial varchar(256) UNIQUE NOT NULL,
  active boolean NOT NULL DEFAULT true,
  created_by varchar(128) NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  disabled_at timestamptz
);

CREATE TABLE IF NOT EXISTS hardware_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_username varchar(64) NOT NULL,
  manufacturer varchar(128) NOT NULL,
  model varchar(128) NOT NULL,
  device_serial varchar(256),
  provider_name varchar(256) NOT NULL,
  container_id varchar(512) NOT NULL,
  public_key_fingerprint varchar(128) NOT NULL,
  certificate_serial varchar(256) UNIQUE NOT NULL,
  certificate_fingerprint varchar(128) UNIQUE NOT NULL,
  certificate_not_after timestamptz NOT NULL,
  assurance_level varchar(32) NOT NULL DEFAULT 'REMOVABLE_KEY_CONTAINER',
  status varchar(32) NOT NULL DEFAULT 'FIRST_USE_PENDING',
  first_used_at timestamptz,
  suspended_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT chk_hardware_token_status CHECK (
    status IN ('FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED', 'REVOKED', 'REPLACED')
  ),
  CONSTRAINT chk_hardware_token_assurance CHECK (
    assurance_level IN ('REMOVABLE_KEY_CONTAINER', 'HARDWARE_CRYPTOGRAPHIC_KEY', 'UNKNOWN')
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_hardware_token_active_device
  ON hardware_tokens(manufacturer, device_serial)
  WHERE device_serial IS NOT NULL AND status IN ('FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED');

CREATE INDEX IF NOT EXISTS idx_hardware_tokens_owner
  ON hardware_tokens(owner_username, status);

CREATE TABLE IF NOT EXISTS token_enrollment_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username varchar(64) NOT NULL,
  operation varchar(32) NOT NULL DEFAULT 'NEW',
  status varchar(40) NOT NULL DEFAULT 'PENDING_APPROVAL',
  requested_by varchar(128) NOT NULL,
  requested_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  requested_validity_days integer NOT NULL DEFAULT 365,
  decided_by varchar(128),
  decided_at timestamptz,
  decision_comment varchar(1000),
  station_id uuid REFERENCES enrollment_stations(id),
  station_authorized_at timestamptz,
  station_authorization_expires_at timestamptz,
  manufacturer varchar(128),
  model varchar(128),
  device_serial varchar(256),
  provider_name varchar(256),
  container_id varchar(512),
  assurance_level varchar(32),
  csr_pem text,
  public_key_fingerprint varchar(128),
  certificate_pem text,
  certificate_chain_pem text,
  certificate_serial varchar(256),
  certificate_fingerprint varchar(128),
  certificate_not_after timestamptz,
  proof_challenge_hash varchar(128),
  proof_expires_at timestamptz,
  token_id uuid REFERENCES hardware_tokens(id),
  completed_at timestamptz,
  failure_code varchar(128),
  failure_message varchar(500),
  CONSTRAINT chk_token_enrollment_operation CHECK (
    operation IN ('NEW', 'REENROLL', 'REPLACE')
  ),
  CONSTRAINT chk_token_enrollment_status CHECK (
    status IN (
      'PENDING_APPROVAL', 'APPROVED', 'REJECTED', 'READY_FOR_ENROLLMENT',
      'CSR_RECEIVED', 'CERTIFICATE_ISSUED', 'FIRST_USE_PENDING', 'ACTIVE',
      'CANCELLED', 'EXPIRED', 'FAILED'
    )
  ),
  CONSTRAINT chk_token_enrollment_validity CHECK (
    requested_validity_days BETWEEN 1 AND 825
  )
);

CREATE INDEX IF NOT EXISTS idx_token_enrollment_status
  ON token_enrollment_requests(status, requested_at DESC);

CREATE INDEX IF NOT EXISTS idx_token_enrollment_username
  ON token_enrollment_requests(username, requested_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS uq_token_enrollment_open_user
  ON token_enrollment_requests(username)
  WHERE status IN (
    'PENDING_APPROVAL', 'APPROVED', 'READY_FOR_ENROLLMENT', 'CSR_RECEIVED',
    'CERTIFICATE_ISSUED', 'FIRST_USE_PENDING'
  );

COMMIT;
