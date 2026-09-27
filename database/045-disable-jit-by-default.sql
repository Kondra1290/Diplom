BEGIN;

-- Resources use their registered target credentials unless JIT is explicitly
-- enabled later in the resource edit form.
UPDATE resources
   SET dynamic_accounts = false,
       updated_at = now()
 WHERE code = 'postgres-demo'
   AND dynamic_accounts = true;

ALTER TABLE resources
  ALTER COLUMN dynamic_accounts SET DEFAULT false;

COMMIT;
