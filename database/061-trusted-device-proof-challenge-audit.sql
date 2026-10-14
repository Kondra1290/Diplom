BEGIN;

INSERT INTO audit_event_types (code, name)
VALUES (
  'TRUSTED_DEVICE_PROOF_CHALLENGE_RENEWED',
  'Обновлена проверка владения ключом доверенного устройства'
)
ON CONFLICT (code) DO UPDATE SET name = EXCLUDED.name;

COMMIT;
