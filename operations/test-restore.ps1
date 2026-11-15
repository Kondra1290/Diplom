param(
  [string]$BackupDirectory,
  [switch]$SkipDatabaseRestore,
  [string]$MaintenanceUser,
  [securestring]$MaintenancePassword
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

$environmentPath = Join-Path $script:ProjectRoot 'backend\.env'
$postgresqlBin = 'C:\Program Files\PostgreSQL\18\bin'
$createdbPath = Join-Path $postgresqlBin 'createdb.exe'
$dropdbPath = Join-Path $postgresqlBin 'dropdb.exe'
$pgRestorePath = Join-Path $postgresqlBin 'pg_restore.exe'
$psqlPath = Join-Path $postgresqlBin 'psql.exe'

if (-not $BackupDirectory) {
  $latestBackup = Get-ChildItem `
    -LiteralPath (Join-Path $script:ProjectRoot 'backups') `
    -Directory `
    -ErrorAction Stop |
      Sort-Object Name -Descending |
      Select-Object -First 1

  if (-not $latestBackup) {
    throw 'No backup directory was found.'
  }

  $BackupDirectory = $latestBackup.FullName
}

$resolvedBackupDirectory = (Resolve-Path -LiteralPath $BackupDirectory).Path
$manifestPath = Join-Path $resolvedBackupDirectory 'manifest.json'
$manifestSignaturePath = Join-Path $resolvedBackupDirectory 'manifest.sig'
$manifestVerifierPath = Join-Path $PSScriptRoot 'backup-manifest-signature.mjs'
$manifestCertificatePath = Join-Path $script:ProjectRoot 'backend\certs\server-cert.pem'

if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
  throw "Backup manifest was not found: $manifestPath"
}

$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$manifestFormatVersion = if (
  $manifest.PSObject.Properties.Name -contains 'formatVersion'
) {
  [int]$manifest.formatVersion
} else {
  1
}

if ($manifestFormatVersion -notin @(1, 2, 3)) {
  throw "Unsupported backup manifest format: $manifestFormatVersion"
}

if ($manifestFormatVersion -ge 3) {
  foreach ($signaturePath in @(
    $manifestSignaturePath,
    $manifestVerifierPath,
    $manifestCertificatePath
  )) {
    if (-not (Test-Path -LiteralPath $signaturePath -PathType Leaf)) {
      throw "Backup signature prerequisite was not found: $signaturePath"
    }
  }

  & node.exe $manifestVerifierPath verify $manifestPath $manifestCertificatePath $manifestSignaturePath

  if ($LASTEXITCODE -ne 0) {
    throw 'Backup manifest signature verification failed.'
  }

  Write-Output 'Backup manifest signature verified.'
} else {
  Write-Warning 'Legacy backup has no signed manifest.'
}

if (-not $manifest.database -or -not $manifest.files) {
  throw 'Backup manifest is incomplete.'
}

$backupDirectoryPrefix = $resolvedBackupDirectory.TrimEnd(
  [IO.Path]::DirectorySeparatorChar,
  [IO.Path]::AltDirectorySeparatorChar
) + [IO.Path]::DirectorySeparatorChar
$verifiedManifestPaths = [System.Collections.Generic.HashSet[string]]::new(
  [StringComparer]::OrdinalIgnoreCase
)

foreach ($file in @($manifest.files)) {
  $manifestRelativePath = [string]$file.path

  if (
    -not $manifestRelativePath -or
    [IO.Path]::IsPathRooted($manifestRelativePath)
  ) {
    throw "Backup manifest contains an unsafe path: $manifestRelativePath"
  }

  $candidatePath = Join-Path $resolvedBackupDirectory ([string]$file.path)
  $resolvedCandidatePath = (Resolve-Path -LiteralPath $candidatePath).Path

  if (-not $resolvedCandidatePath.StartsWith(
      $backupDirectoryPrefix,
      [StringComparison]::OrdinalIgnoreCase
    )) {
    throw "Backup manifest contains an unsafe path: $($file.path)"
  }

  if (-not $verifiedManifestPaths.Add($resolvedCandidatePath)) {
    throw "Backup manifest contains a duplicate path: $($file.path)"
  }

  if (-not $file.sha256 -or [string]$file.sha256 -notmatch '^[A-Fa-f0-9]{64}$') {
    throw "Backup manifest contains an invalid SHA-256: $($file.path)"
  }

  $actualChecksum = (
    Get-FileHash -LiteralPath $resolvedCandidatePath -Algorithm SHA256
  ).Hash

  if ($actualChecksum -ne [string]$file.sha256) {
    throw "Backup checksum mismatch: $($file.path)"
  }

  Write-Output "Checksum verified: $($file.path)"
}

$databaseDumpPath = Join-Path $resolvedBackupDirectory "$($manifest.database).dump"

if (-not (Test-Path -LiteralPath $databaseDumpPath -PathType Leaf)) {
  throw "PostgreSQL dump was not found: $databaseDumpPath"
}

if (-not $verifiedManifestPaths.Contains((Resolve-Path -LiteralPath $databaseDumpPath).Path)) {
  throw 'PostgreSQL dump is not protected by the backup manifest checksum.'
}

if ([bool]$manifest.vaultIncluded) {
  $vaultArchivePath = Join-Path $resolvedBackupDirectory 'vault-cold-backup.zip'

  if (-not (Test-Path -LiteralPath $vaultArchivePath -PathType Leaf)) {
    throw "Vault archive was not found: $vaultArchivePath"
  }

  if (-not $verifiedManifestPaths.Contains((Resolve-Path -LiteralPath $vaultArchivePath).Path)) {
    throw 'Vault archive is not protected by the backup manifest checksum.'
  }

  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $archive = [System.IO.Compression.ZipFile]::OpenRead($vaultArchivePath)

  try {
    $entries = @(
      $archive.Entries |
        ForEach-Object { $_.FullName.Replace('\', '/') }
    )

    foreach ($requiredEntry in @(
      'vault/runtime/bootstrap.encrypted.json',
      'vault/server.hcl'
    )) {
      if ($requiredEntry -notin $entries) {
        throw "Vault archive entry is missing: $requiredEntry"
      }
    }

    if (-not ($entries | Where-Object { $_.StartsWith('vault/data/') })) {
      throw 'Vault archive does not contain file-storage data.'
    }

    Write-Output 'Vault archive structure verified.'
  } finally {
    $archive.Dispose()
  }

  $vaultAuditArchivePath = Join-Path $resolvedBackupDirectory 'vault-audit-log.zip'

  if (Test-Path -LiteralPath $vaultAuditArchivePath -PathType Leaf) {
    if (-not $verifiedManifestPaths.Contains((Resolve-Path -LiteralPath $vaultAuditArchivePath).Path)) {
      throw 'Vault audit log archive is not protected by the backup manifest checksum.'
    }

    Write-Output 'Vault audit archive checksum verified.'
  }
}

if ($SkipDatabaseRestore) {
  Write-Output 'Backup verification completed without database restore.'
  exit 0
}

foreach ($requiredPath in @(
  $environmentPath,
  $createdbPath,
  $dropdbPath,
  $pgRestorePath,
  $psqlPath
)) {
  if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
    throw "Restore prerequisite was not found: $requiredPath"
  }
}

$settings = Import-EnvironmentSettings -Path $environmentPath
Set-LibpqTlsEnvironment -Settings $settings

foreach ($name in @('PGHOST', 'PGPORT', 'PGUSER', 'PGPASSWORD')) {
  if (-not $settings.ContainsKey($name) -or -not $settings[$name]) {
    throw "Required database setting is missing: $name"
  }
}

$testDatabase = "pm_restore_test_$((Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss'))_$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
$previousPgPassword = $env:PGPASSWORD
$databaseCreated = $false
$passwordPointer = [IntPtr]::Zero
$databaseUser = $settings.PGUSER
$databasePassword = $settings.PGPASSWORD

if ($MaintenanceUser) {
  $databaseUser = $MaintenanceUser

  if (-not $MaintenancePassword) {
    $MaintenancePassword = Read-Host `
      "Введите пароль обслуживающей роли PostgreSQL $MaintenanceUser" `
      -AsSecureString
  }

  $passwordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR(
    $MaintenancePassword
  )
  $databasePassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR(
    $passwordPointer
  )
}

try {
  $env:PGPASSWORD = $databasePassword

  & $createdbPath `
    -h $settings.PGHOST `
    -p $settings.PGPORT `
    -U $databaseUser `
    --encoding=UTF8 `
    $testDatabase

  if ($LASTEXITCODE -ne 0) {
    throw "Temporary restore database creation failed. Use -MaintenanceUser with a dedicated PostgreSQL role that has CREATEDB; do not grant this privilege to the backend application role."
  }

  $databaseCreated = $true

  & $pgRestorePath `
    -h $settings.PGHOST `
    -p $settings.PGPORT `
    -U $databaseUser `
    -d $testDatabase `
    --exit-on-error `
    --no-owner `
    --no-privileges `
    $databaseDumpPath

  if ($LASTEXITCODE -ne 0) {
    throw "PostgreSQL restore test failed with exit code $LASTEXITCODE."
  }

  $requiredTables = @(
    'resources',
    'access_requests',
    'audit_logs',
    'audit_event_types',
    'audit_sources',
    'audit_results',
    'audit_severity_levels',
    'audit_actions',
    'audit_object_types',
    'demo_client_certificate_revocations',
    'credential_references',
    'credential_rotation_jobs',
    'user_resource_access_policies',
    'access_review_campaigns',
    'access_review_items',
    'security_alerts',
    'notification_outbox',
    'audit_checkpoint_delivery_state',
    'resource_approval_policy_changes',
    'enrollment_stations',
    'hardware_tokens',
    'token_enrollment_requests',
    'trusted_devices',
    'trusted_device_enrollments',
    'trusted_device_enrollment_requests',
    'trusted_device_deletion_requests',
    'schema_migrations'
  )
  $tableList = ($requiredTables | ForEach-Object { "'$_'" }) -join ','
  $restoredTableCount = & $psqlPath `
    -h $settings.PGHOST `
    -p $settings.PGPORT `
    -U $databaseUser `
    -d $testDatabase `
    -X `
    --tuples-only `
    --no-align `
    --command "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name IN ($tableList);"

  if ($LASTEXITCODE -ne 0) {
    throw 'Could not inspect the restored database.'
  }

  if ([int]$restoredTableCount.Trim() -ne $requiredTables.Count) {
    throw "The restored database is incomplete: expected $($requiredTables.Count) required tables."
  }

  $migrationRegistryExists = & $psqlPath `
    -h $settings.PGHOST `
    -p $settings.PGPORT `
    -U $databaseUser `
    -d $testDatabase `
    -X `
    --tuples-only `
    --no-align `
    --command "SELECT to_regclass('public.schema_migrations') IS NOT NULL;"

  if ($LASTEXITCODE -ne 0) {
    throw 'Could not inspect the restored migration registry.'
  }

  if ($migrationRegistryExists.Trim() -ne 't') {
    Write-Warning 'Backup predates the schema_migrations registry. Apply current migrations after a real restore.'
  }

  $hashVersion = & $psqlPath `
    -h $settings.PGHOST `
    -p $settings.PGPORT `
    -U $databaseUser `
    -d $testDatabase `
    -X `
    --tuples-only `
    --no-align `
    --command "SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'audit_log_calculate_hash_v3') THEN 3 WHEN EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'audit_log_calculate_hash_v2') THEN 2 ELSE 1 END;"

  if ($LASTEXITCODE -ne 0) {
    throw 'Could not determine the restored audit hash format.'
  }

  $auditHashPredicate = if ([int]$hashVersion.Trim() -ge 3) {
    "CASE hash_schema_version WHEN 1 THEN audit_log_calculate_hash(previous_hash, id, created_at, correlation_id, event_type_id, source_id, result_id, severity_id, action_id, object_type_id, actor_username, actor_role, actor_groups, object_name, ip_address, message) WHEN 2 THEN audit_log_calculate_hash_v2(previous_hash, id, created_at, correlation_id, session_id, event_type_id, source_id, result_id, severity_id, action_id, object_type_id, actor_username, actor_role, actor_groups, object_name, ip_address, message) WHEN 3 THEN audit_log_calculate_hash_v3(previous_hash, id, created_at, correlation_id, session_id, event_type_id, source_id, result_id, severity_id, action_id, object_type_id, actor_username, actor_role, actor_groups, object_name, ip_address, message, target_operation, target_status, duration_ms, rows_affected) END"
  } elseif ([int]$hashVersion.Trim() -eq 2) {
    "CASE hash_schema_version WHEN 1 THEN audit_log_calculate_hash(previous_hash, id, created_at, correlation_id, event_type_id, source_id, result_id, severity_id, action_id, object_type_id, actor_username, actor_role, actor_groups, object_name, ip_address, message) WHEN 2 THEN audit_log_calculate_hash_v2(previous_hash, id, created_at, correlation_id, session_id, event_type_id, source_id, result_id, severity_id, action_id, object_type_id, actor_username, actor_role, actor_groups, object_name, ip_address, message) END"
  } else {
    "audit_log_calculate_hash(previous_hash, id, created_at, correlation_id, event_type_id, source_id, result_id, severity_id, action_id, object_type_id, actor_username, actor_role, actor_groups, object_name, ip_address, message)"
  }

  $invalidAuditChainRows = & $psqlPath `
    -h $settings.PGHOST `
    -p $settings.PGPORT `
    -U $databaseUser `
    -d $testDatabase `
    -X `
    --tuples-only `
    --no-align `
    --command "WITH ordered AS (SELECT log.*, lag(entry_hash) OVER (ORDER BY id) AS expected_previous_hash, row_number() OVER (ORDER BY id) AS chain_position FROM audit_logs log) SELECT count(*) FROM ordered WHERE entry_hash IS DISTINCT FROM $auditHashPredicate OR (chain_position = 1 AND previous_hash IS NOT NULL) OR (chain_position > 1 AND previous_hash IS DISTINCT FROM expected_previous_hash);"

  if ($LASTEXITCODE -ne 0) {
    throw 'Could not verify the restored audit hash chain.'
  }

  if ([int]$invalidAuditChainRows.Trim() -ne 0) {
    throw "The restored audit hash chain is invalid: $($invalidAuditChainRows.Trim()) row(s)."
  }

  Write-Output 'Restored audit hash chain verified.'

  Write-Output "PostgreSQL restore verified in temporary database: $testDatabase"
} finally {
  if ($databaseCreated) {
    & $dropdbPath `
      -h $settings.PGHOST `
      -p $settings.PGPORT `
      -U $databaseUser `
      --if-exists `
      --force `
      $testDatabase

    if ($LASTEXITCODE -ne 0) {
      Write-Warning "Temporary restore database could not be removed: $testDatabase"
    } else {
      Write-Output "Temporary restore database removed: $testDatabase"
    }
  }

  if ($null -eq $previousPgPassword) {
    Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
  } else {
    $env:PGPASSWORD = $previousPgPassword
  }

  if ($passwordPointer -ne [IntPtr]::Zero) {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($passwordPointer)
  }
}

Write-Output 'Backup restore test completed successfully.'
