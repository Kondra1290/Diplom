BEGIN;

ALTER TABLE access_approvals
  ADD COLUMN IF NOT EXISTS reservation_id uuid,
  ADD COLUMN IF NOT EXISTS reserved_at timestamptz,
  ADD COLUMN IF NOT EXISTS reservation_expires_at timestamptz;

ALTER TABLE access_approvals
  DROP CONSTRAINT IF EXISTS chk_access_approvals_status,
  DROP CONSTRAINT IF EXISTS chk_access_approvals_reservation;

ALTER TABLE access_approvals
  ADD CONSTRAINT chk_access_approvals_status CHECK (
    status IN (
      'PENDING', 'APPROVED', 'RESERVED', 'REJECTED', 'CONSUMED', 'EXPIRED'
    )
  ),
  ADD CONSTRAINT chk_access_approvals_reservation CHECK (
    (
      status = 'RESERVED'
      AND reservation_id IS NOT NULL
      AND reserved_at IS NOT NULL
      AND reservation_expires_at IS NOT NULL
    )
    OR
    (
      status <> 'RESERVED'
      AND reservation_id IS NULL
      AND reserved_at IS NULL
      AND reservation_expires_at IS NULL
    )
  );

CREATE UNIQUE INDEX IF NOT EXISTS uq_access_approvals_reservation_id
  ON access_approvals (reservation_id)
  WHERE reservation_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_access_approvals_reservation_expiry
  ON access_approvals (reservation_expires_at)
  WHERE status = 'RESERVED';

COMMIT;
