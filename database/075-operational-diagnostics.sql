BEGIN;

CREATE TABLE IF NOT EXISTS resource_health_statuses (
  resource_code varchar(128) PRIMARY KEY REFERENCES resources(code) ON DELETE CASCADE,
  status varchar(32) NOT NULL,
  failure_code varchar(64),
  safe_message varchar(500),
  latency_ms integer,
  checked_at timestamptz NOT NULL,
  last_success_at timestamptz,
  status_changed_at timestamptz,
  consecutive_failures integer NOT NULL DEFAULT 0,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT chk_resource_health_status CHECK (
    status IN (
      'UNKNOWN',
      'HEALTHY',
      'DEGRADED',
      'UNREACHABLE',
      'TIMEOUT',
      'TLS_FAILED',
      'AUTH_FAILED',
      'CONFIGURATION_ERROR',
      'DISABLED'
    )
  ),
  CONSTRAINT chk_resource_health_latency CHECK (
    latency_ms IS NULL OR latency_ms >= 0
  ),
  CONSTRAINT chk_resource_health_failures CHECK (consecutive_failures >= 0)
);

CREATE INDEX IF NOT EXISTS idx_resource_health_status
  ON resource_health_statuses(status, checked_at DESC);

COMMENT ON TABLE resource_health_statuses IS
  'Latest backend-side operational probe for every target resource. Contains no credentials or response bodies.';

COMMIT;
