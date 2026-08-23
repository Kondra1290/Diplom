BEGIN;

ALTER TABLE resources
  ADD COLUMN IF NOT EXISTS approval_required boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS approval_ttl_seconds integer NOT NULL DEFAULT 900,
  ADD COLUMN IF NOT EXISTS dynamic_accounts boolean NOT NULL DEFAULT false;

ALTER TABLE resources
  DROP CONSTRAINT IF EXISTS chk_resources_approval_ttl;

ALTER TABLE resources
  ADD CONSTRAINT chk_resources_approval_ttl
  CHECK (approval_ttl_seconds BETWEEN 60 AND 86400);

UPDATE resources
   SET approval_required = true
 WHERE code IN ('admin-panel', 'grafana-admin-test', 'postgres-superuser-test');

UPDATE resources
   SET dynamic_accounts = true
 WHERE code = 'postgres-demo';

CREATE TABLE IF NOT EXISTS access_approvals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  correlation_id uuid NOT NULL UNIQUE REFERENCES access_requests(correlation_id),
  requester_username varchar(128) NOT NULL,
  resource_code varchar(128) NOT NULL,
  justification varchar(1000) NOT NULL,
  status varchar(32) NOT NULL DEFAULT 'PENDING',
  requested_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  decided_at timestamptz,
  decided_by varchar(128),
  decision_comment varchar(1000),
  consumed_at timestamptz,
  CONSTRAINT chk_access_approvals_status CHECK (
    status IN ('PENDING', 'APPROVED', 'REJECTED', 'CONSUMED', 'EXPIRED')
  )
);

CREATE INDEX IF NOT EXISTS idx_access_approvals_requester
  ON access_approvals (requester_username, requested_at DESC);

CREATE INDEX IF NOT EXISTS idx_access_approvals_pending
  ON access_approvals (status, requested_at ASC);

CREATE TABLE IF NOT EXISTS jit_account_leases (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  correlation_id uuid NOT NULL UNIQUE REFERENCES access_requests(correlation_id),
  resource_code varchar(128) NOT NULL,
  owner_username varchar(128) NOT NULL,
  target_username varchar(128) NOT NULL UNIQUE,
  inherited_role varchar(128) NOT NULL,
  status varchar(32) NOT NULL DEFAULT 'ACTIVE',
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  last_error varchar(1000),
  CONSTRAINT chk_jit_account_leases_status CHECK (
    status IN ('ACTIVE', 'REVOKED', 'EXPIRED', 'ERROR')
  )
);

CREATE INDEX IF NOT EXISTS idx_jit_account_leases_active
  ON jit_account_leases (status, expires_at);

COMMIT;
