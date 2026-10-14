BEGIN;

-- PAM always opens target sessions with a registered credential reference.
-- Dynamic/JIT target accounts cannot be enabled through the application or SQL.
UPDATE resources
   SET dynamic_accounts = false,
       updated_at = now()
 WHERE dynamic_accounts = true;

ALTER TABLE resources
  ALTER COLUMN dynamic_accounts SET DEFAULT false;

ALTER TABLE resources
  DROP CONSTRAINT IF EXISTS chk_resources_dynamic_accounts_disabled;

ALTER TABLE resources
  ADD CONSTRAINT chk_resources_dynamic_accounts_disabled
  CHECK (dynamic_accounts = false);

COMMIT;
