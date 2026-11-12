BEGIN;

CREATE TABLE IF NOT EXISTS client_certificate_action_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  certificate_serial varchar(128) NOT NULL,
  owner_username varchar(128) NOT NULL,
  action varchar(16) NOT NULL,
  status varchar(16) NOT NULL DEFAULT 'PENDING',
  requested_by varchar(128) NOT NULL,
  requested_at timestamptz NOT NULL DEFAULT now(),
  decided_by varchar(128),
  decided_at timestamptz,
  decision_comment varchar(1000),
  CONSTRAINT chk_client_certificate_action CHECK (
    action IN ('SUSPEND', 'REVOKE')
  ),
  CONSTRAINT chk_client_certificate_action_request_status CHECK (
    status IN ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED')
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_client_certificate_action_request_pending
  ON client_certificate_action_requests(certificate_serial)
  WHERE status = 'PENDING';

CREATE INDEX IF NOT EXISTS idx_client_certificate_action_requests_requested_at
  ON client_certificate_action_requests(requested_at DESC);

COMMIT;
