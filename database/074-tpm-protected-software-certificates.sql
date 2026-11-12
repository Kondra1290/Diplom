BEGIN;

ALTER TABLE software_certificate_enrollments
  ADD COLUMN IF NOT EXISTS key_platform varchar(16),
  ADD COLUMN IF NOT EXISTS key_provider varchar(128),
  ADD COLUMN IF NOT EXISTS key_protection varchar(32),
  ADD COLUMN IF NOT EXISTS key_attestation_level varchar(32);

ALTER TABLE software_certificate_enrollments
  DROP CONSTRAINT IF EXISTS chk_software_certificate_key_platform,
  DROP CONSTRAINT IF EXISTS chk_software_certificate_key_protection,
  DROP CONSTRAINT IF EXISTS chk_software_certificate_key_attestation_level;

ALTER TABLE software_certificate_enrollments
  ADD CONSTRAINT chk_software_certificate_key_platform CHECK (
    key_platform IS NULL OR key_platform IN ('WINDOWS', 'LINUX')
  ),
  ADD CONSTRAINT chk_software_certificate_key_protection CHECK (
    key_protection IS NULL OR key_protection IN ('WINDOWS_TPM', 'LINUX_TPM2')
  ),
  ADD CONSTRAINT chk_software_certificate_key_attestation_level CHECK (
    key_attestation_level IS NULL OR key_attestation_level IN ('TPM_DECLARED', 'TPM_ATTESTED')
  );

COMMENT ON COLUMN software_certificate_enrollments.key_attestation_level IS
  'TPM_DECLARED means the official installer selected a TPM provider and proved possession. TPM_ATTESTED may be set only after server-side EK/AK attestation verification.';

COMMIT;
