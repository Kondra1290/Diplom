BEGIN;

-- A system cancellation is distinct from an approver rejection.
ALTER TABLE hardware_token_action_requests
  DROP CONSTRAINT IF EXISTS chk_hardware_token_action_request_status;

ALTER TABLE hardware_token_action_requests
  ADD CONSTRAINT chk_hardware_token_action_request_status CHECK (
    status IN ('PENDING', 'APPROVED', 'REJECTED', 'CANCELLED')
  );

-- Select the operational record of every physical device. Active bindings
-- win; timestamps make the choice deterministic for historical rows.
CREATE TEMPORARY TABLE hardware_token_canonical_map ON COMMIT DROP AS
WITH ranked AS (
  SELECT
    id,
    lower(manufacturer) AS manufacturer_key,
    device_serial,
    row_number() OVER (
      PARTITION BY lower(manufacturer), device_serial
      ORDER BY
        CASE status
          WHEN 'ACTIVE' THEN 1
          WHEN 'FIRST_USE_PENDING' THEN 2
          WHEN 'SUSPENDED' THEN 3
          WHEN 'UNBOUND' THEN 4
          WHEN 'REVOKED' THEN 5
          WHEN 'REPLACED' THEN 6
          ELSE 7
        END,
        updated_at DESC,
        created_at DESC,
        id DESC
    ) AS position
  FROM hardware_tokens
  WHERE device_serial IS NOT NULL
), canonical AS (
  SELECT manufacturer_key, device_serial, id AS canonical_id
  FROM ranked
  WHERE position = 1
)
SELECT ranked.id AS duplicate_id, canonical.canonical_id
FROM ranked
JOIN canonical USING (manufacturer_key, device_serial)
WHERE ranked.position > 1;

-- Pending decisions no longer describe a stable certificate binding after
-- physical-device records are merged.
UPDATE hardware_token_action_requests AS request
   SET status = 'CANCELLED',
       decided_by = 'system:physical-token-deduplication',
       decided_at = now(),
       decision_comment = 'Заявка отменена: дубли одного физического токена объединены'
 WHERE request.status = 'PENDING'
   AND request.token_id IN (
     SELECT duplicate_id FROM hardware_token_canonical_map
     UNION
     SELECT canonical_id FROM hardware_token_canonical_map
   );

UPDATE token_enrollment_requests AS request
   SET token_id = mapping.canonical_id
  FROM hardware_token_canonical_map AS mapping
 WHERE request.token_id = mapping.duplicate_id;

UPDATE token_enrollment_requests AS request
   SET test_rebind_source_id = mapping.canonical_id
  FROM hardware_token_canonical_map AS mapping
 WHERE request.test_rebind_source_id = mapping.duplicate_id;

UPDATE token_setup_challenges AS challenge
   SET token_id = mapping.canonical_id
  FROM hardware_token_canonical_map AS mapping
 WHERE challenge.token_id = mapping.duplicate_id;

UPDATE hardware_token_action_requests AS request
   SET token_id = mapping.canonical_id
  FROM hardware_token_canonical_map AS mapping
 WHERE request.token_id = mapping.duplicate_id;

DELETE FROM hardware_tokens AS token
 USING hardware_token_canonical_map AS mapping
 WHERE token.id = mapping.duplicate_id;

DROP INDEX IF EXISTS uq_hardware_token_active_device;

CREATE UNIQUE INDEX uq_hardware_token_physical_device
  ON hardware_tokens(lower(manufacturer), device_serial)
  WHERE device_serial IS NOT NULL;

COMMIT;
