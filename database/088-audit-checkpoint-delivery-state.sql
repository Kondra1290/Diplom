BEGIN;

CREATE TABLE IF NOT EXISTS audit_checkpoint_delivery_state (
  id smallint PRIMARY KEY DEFAULT 1,
  last_attempt_at timestamptz,
  last_success_at timestamptz,
  confirmed_event_id bigint,
  consecutive_failures integer NOT NULL DEFAULT 0,
  first_failure_at timestamptz,
  next_attempt_at timestamptz,
  last_error varchar(500),
  active_alert_id uuid REFERENCES security_alerts(id) ON DELETE SET NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT chk_audit_checkpoint_delivery_singleton CHECK (id = 1),
  CONSTRAINT chk_audit_checkpoint_delivery_failures
    CHECK (consecutive_failures >= 0)
);

INSERT INTO audit_checkpoint_delivery_state (id)
VALUES (1)
ON CONFLICT (id) DO NOTHING;

ALTER TABLE security_alerts
  DROP CONSTRAINT IF EXISTS chk_security_alert_status;

ALTER TABLE security_alerts
  ADD CONSTRAINT chk_security_alert_status
    CHECK (status IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED')),
  ADD COLUMN IF NOT EXISTS deduplication_key varchar(255),
  ADD COLUMN IF NOT EXISTS occurrence_count integer NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS last_occurred_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS resolved_at timestamptz;

CREATE UNIQUE INDEX IF NOT EXISTS uq_security_alerts_active_deduplication
  ON security_alerts (deduplication_key)
  WHERE deduplication_key IS NOT NULL AND status IN ('OPEN', 'ACKNOWLEDGED');

COMMIT;
