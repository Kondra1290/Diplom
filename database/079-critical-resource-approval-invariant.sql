BEGIN;

UPDATE resources
   SET approval_required = true,
       approval_policy_locked = true,
       updated_at = now()
 WHERE critical_resource = true
   AND (approval_required = false OR approval_policy_locked = false);

ALTER TABLE resources
  DROP CONSTRAINT IF EXISTS chk_resources_critical_requires_approval;

ALTER TABLE resources
  ADD CONSTRAINT chk_resources_critical_requires_approval CHECK (
    NOT critical_resource OR (approval_required AND approval_policy_locked)
  );

CREATE OR REPLACE FUNCTION prevent_resource_criticality_change()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF NEW.critical_resource IS DISTINCT FROM OLD.critical_resource THEN
    RAISE EXCEPTION 'Признак критического ресурса нельзя изменить после создания';
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_resources_criticality_immutable ON resources;

CREATE TRIGGER trg_resources_criticality_immutable
BEFORE UPDATE OF critical_resource ON resources
FOR EACH ROW
EXECUTE FUNCTION prevent_resource_criticality_change();

COMMIT;
