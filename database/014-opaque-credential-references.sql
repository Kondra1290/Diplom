BEGIN;

CREATE TABLE IF NOT EXISTS credential_references (
  id uuid PRIMARY KEY,
  label varchar(255) NOT NULL UNIQUE,
  vault_mount varchar(128) NOT NULL,
  vault_path varchar(512) NOT NULL,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT uq_credential_references_vault_location UNIQUE (vault_mount, vault_path),
  CONSTRAINT chk_credential_references_mount CHECK (vault_mount ~ '^[A-Za-z0-9_-]+$'),
  CONSTRAINT chk_credential_references_path CHECK (vault_path ~ '^(?!/)(?!.*//)[A-Za-z0-9._/-]+$')
);

ALTER TABLE resources
  ADD COLUMN IF NOT EXISTS credential_reference_id uuid;

INSERT INTO credential_references (id, label, vault_mount, vault_path)
SELECT gen_random_uuid(), min(name) || ' — служебная учётная запись', vault_mount, vault_path
FROM resources
GROUP BY vault_mount, vault_path
ON CONFLICT (vault_mount, vault_path) DO NOTHING;

UPDATE resources AS resource
SET credential_reference_id = reference.id
FROM credential_references AS reference
WHERE resource.credential_reference_id IS NULL
  AND reference.vault_mount = resource.vault_mount
  AND reference.vault_path = resource.vault_path;

ALTER TABLE resources ALTER COLUMN credential_reference_id SET NOT NULL;
ALTER TABLE resources DROP CONSTRAINT IF EXISTS fk_resources_credential_reference;
ALTER TABLE resources ADD CONSTRAINT fk_resources_credential_reference FOREIGN KEY (credential_reference_id) REFERENCES credential_references(id) ON UPDATE RESTRICT ON DELETE RESTRICT;
CREATE INDEX IF NOT EXISTS idx_resources_credential_reference_id ON resources (credential_reference_id);

COMMIT;
