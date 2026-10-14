BEGIN;

CREATE TABLE IF NOT EXISTS hardware_token_action_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_id uuid NOT NULL REFERENCES hardware_tokens(id) ON DELETE RESTRICT,
  action varchar(16) NOT NULL,
  status varchar(16) NOT NULL DEFAULT 'PENDING',
  requested_by varchar(128) NOT NULL,
  requested_at timestamptz NOT NULL DEFAULT now(),
  decided_by varchar(128),
  decided_at timestamptz,
  decision_comment varchar(1000),
  CONSTRAINT chk_hardware_token_action CHECK (
    action IN ('SUSPEND', 'REVOKE')
  ),
  CONSTRAINT chk_hardware_token_action_request_status CHECK (
    status IN ('PENDING', 'APPROVED', 'REJECTED')
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_hardware_token_action_request_pending
  ON hardware_token_action_requests(token_id)
  WHERE status = 'PENDING';

CREATE INDEX IF NOT EXISTS idx_hardware_token_action_requests_requested_at
  ON hardware_token_action_requests(requested_at DESC);

COMMIT;
