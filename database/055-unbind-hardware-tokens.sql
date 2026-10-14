BEGIN;

ALTER TABLE hardware_tokens
  DROP CONSTRAINT IF EXISTS chk_hardware_token_status;

ALTER TABLE hardware_tokens
  ADD CONSTRAINT chk_hardware_token_status CHECK (
    status IN (
      'FIRST_USE_PENDING',
      'ACTIVE',
      'SUSPENDED',
      'UNBOUND',
      'REVOKED',
      'REPLACED'
    )
  );

COMMENT ON COLUMN hardware_tokens.status IS
  'UNBOUND означает, что сертификат больше не даёт доступ прежнему владельцу, но запись о привязке сохранена для аудита';

COMMIT;
