BEGIN;

ALTER TABLE enrollment_stations
  ADD COLUMN IF NOT EXISTS administrator_username varchar(128),
  ADD COLUMN IF NOT EXISTS registered_ip_address varchar(64);

UPDATE enrollment_stations
SET administrator_username = CASE
  WHEN lower(name) = 'pam-enrollment-station-02' THEN 'admin2'
  WHEN lower(name) = 'pam-enrollment-station-01' THEN 'admin1'
  ELSE lower(created_by)
END
WHERE administrator_username IS NULL;

UPDATE enrollment_stations
SET registered_ip_address = CASE
  WHEN lower(name) = 'pam-enrollment-station-02' THEN '192.168.56.105'
  WHEN lower(name) = 'pam-enrollment-station-01' THEN '127.0.0.1'
  ELSE registered_ip_address
END
WHERE registered_ip_address IS NULL;

ALTER TABLE enrollment_stations
  ALTER COLUMN administrator_username SET NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_enrollment_station_administrator
  ON enrollment_stations(lower(administrator_username));

CREATE UNIQUE INDEX IF NOT EXISTS uq_enrollment_station_registered_ip
  ON enrollment_stations(registered_ip_address)
  WHERE registered_ip_address IS NOT NULL;

ALTER TABLE enrollment_station_requests
  ADD COLUMN IF NOT EXISTS administrator_username varchar(128);

UPDATE enrollment_station_requests
SET administrator_username = lower(requested_by)
WHERE administrator_username IS NULL;

ALTER TABLE enrollment_station_requests
  ALTER COLUMN administrator_username SET NOT NULL;

CREATE TABLE IF NOT EXISTS administrator_station_authorizations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  station_id uuid NOT NULL REFERENCES enrollment_stations(id) ON DELETE CASCADE,
  administrator_username varchar(128) NOT NULL,
  code_hash varchar(128) UNIQUE NOT NULL,
  ip_address varchar(64) NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_station_admin_authorization_expiry
  ON administrator_station_authorizations(expires_at);

CREATE TABLE IF NOT EXISTS administrator_station_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  station_id uuid NOT NULL REFERENCES enrollment_stations(id) ON DELETE CASCADE,
  administrator_username varchar(128) NOT NULL,
  token_hash varchar(128) UNIQUE NOT NULL,
  administrator_certificate_serial varchar(256) NOT NULL,
  ip_address varchar(64) NOT NULL,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_station_admin_session_identity
  ON administrator_station_sessions(administrator_username, expires_at);

CREATE INDEX IF NOT EXISTS idx_station_admin_session_expiry
  ON administrator_station_sessions(expires_at);

COMMIT;
