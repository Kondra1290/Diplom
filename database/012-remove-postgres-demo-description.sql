BEGIN;

UPDATE resources
SET description = NULL,
    updated_at = now()
WHERE code = 'postgres-demo';

COMMIT;
