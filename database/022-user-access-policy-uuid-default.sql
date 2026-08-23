BEGIN;

ALTER TABLE user_resource_access_policies
  ALTER COLUMN id SET DEFAULT gen_random_uuid();

COMMIT;
