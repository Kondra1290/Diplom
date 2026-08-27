BEGIN;

ALTER TABLE resources
  ADD COLUMN IF NOT EXISTS critical_resource boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS approval_policy_locked boolean NOT NULL DEFAULT false;

UPDATE resources
   SET critical_resource = true,
       approval_required = true,
       approval_policy_locked = true
 WHERE code IN ('admin-panel', 'grafana-admin-test', 'postgres-superuser-test');

ALTER TABLE resources
  DROP CONSTRAINT IF EXISTS chk_resources_critical_approval;

ALTER TABLE resources
  ADD CONSTRAINT chk_resources_critical_approval CHECK (
    NOT critical_resource OR approval_policy_locked
  );

CREATE TABLE IF NOT EXISTS resource_approval_policy_changes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  resource_code varchar(128) NOT NULL REFERENCES resources(code) ON DELETE CASCADE,
  requested_approval_required boolean NOT NULL,
  justification varchar(1000) NOT NULL,
  status varchar(32) NOT NULL DEFAULT 'PENDING',
  requested_by varchar(128) NOT NULL,
  requested_at timestamptz NOT NULL DEFAULT now(),
  decided_by varchar(128),
  decided_at timestamptz,
  decision_comment varchar(1000),
  CONSTRAINT chk_resource_policy_change_status
    CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED'))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_resource_policy_change_pending
  ON resource_approval_policy_changes(resource_code)
  WHERE status = 'PENDING';

ALTER TABLE user_resource_access_policies
  ADD COLUMN IF NOT EXISTS assigned_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS assigned_by varchar(128) NOT NULL DEFAULT 'migration',
  ADD COLUMN IF NOT EXISTS last_reviewed_at timestamptz,
  ADD COLUMN IF NOT EXISTS last_reviewed_by varchar(128),
  ADD COLUMN IF NOT EXISTS review_due_at timestamptz NOT NULL DEFAULT (now() + interval '90 days');

CREATE INDEX IF NOT EXISTS idx_user_resource_access_review_due
  ON user_resource_access_policies (review_due_at);

CREATE TABLE IF NOT EXISTS access_review_campaigns (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  status varchar(24) NOT NULL DEFAULT 'OPEN',
  created_by varchar(128) NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  due_at timestamptz NOT NULL,
  completed_at timestamptz,
  CONSTRAINT chk_access_review_campaign_status CHECK (status IN ('OPEN', 'COMPLETED'))
);

CREATE TABLE IF NOT EXISTS access_review_items (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  campaign_id uuid NOT NULL REFERENCES access_review_campaigns(id) ON DELETE CASCADE,
  policy_id uuid REFERENCES user_resource_access_policies(id) ON DELETE SET NULL,
  username varchar(64) NOT NULL,
  resource_code varchar(128) NOT NULL,
  decision varchar(24) NOT NULL DEFAULT 'PENDING',
  reviewed_by varchar(128),
  reviewed_at timestamptz,
  comment varchar(1000),
  CONSTRAINT uq_access_review_item UNIQUE (campaign_id, policy_id),
  CONSTRAINT chk_access_review_item_decision CHECK (decision IN ('PENDING', 'CONFIRMED', 'REVOKE_REQUIRED'))
);

CREATE INDEX IF NOT EXISTS idx_access_review_items_campaign
  ON access_review_items (campaign_id, decision);

CREATE TABLE IF NOT EXISTS security_alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  correlation_id uuid NOT NULL,
  audit_log_id bigint REFERENCES audit_logs(id),
  event_type varchar(128) NOT NULL,
  severity varchar(16) NOT NULL,
  actor_username varchar(128) NOT NULL,
  object_name varchar(255),
  message text,
  status varchar(24) NOT NULL DEFAULT 'OPEN',
  created_at timestamptz NOT NULL DEFAULT now(),
  acknowledged_at timestamptz,
  acknowledged_by varchar(128),
  CONSTRAINT chk_security_alert_status CHECK (status IN ('OPEN', 'ACKNOWLEDGED'))
);

CREATE INDEX IF NOT EXISTS idx_security_alerts_status_created
  ON security_alerts (status, created_at DESC);

CREATE TABLE IF NOT EXISTS notification_outbox (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  alert_id uuid NOT NULL REFERENCES security_alerts(id) ON DELETE CASCADE,
  destination varchar(32) NOT NULL,
  status varchar(24) NOT NULL DEFAULT 'PENDING',
  attempt_count integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  delivered_at timestamptz,
  last_error varchar(500),
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT chk_notification_outbox_status CHECK (status IN ('PENDING', 'DELIVERED', 'FAILED'))
);

CREATE INDEX IF NOT EXISTS idx_notification_outbox_delivery
  ON notification_outbox (status, next_attempt_at);

COMMIT;
