param(
  [string]$OutputRoot = (Join-Path (Split-Path -Parent $PSScriptRoot) 'backups'),
  [switch]$DatabaseOnly
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

$environmentPath = Join-Path $script:ProjectRoot 'backend\.env'
$pgDumpPath = 'C:\Program Files\PostgreSQL\18\bin\pg_dump.exe'

if (-not (Test-Path -LiteralPath $environmentPath)) {
  throw "Environment file was not found: $environmentPath"
}

if (-not (Test-Path -LiteralPath $pgDumpPath)) {
  throw "pg_dump was not found: $pgDumpPath"
}

$settings = Import-EnvironmentSettings -Path $environmentPath
Set-LibpqTlsEnvironment -Settings $settings

$vaultRuntime = Get-VaultRuntimeSettings -Settings $settings
if (-not $DatabaseOnly -and -not $vaultRuntime.IsLocal) {
  throw "Vault is remote at $($vaultRuntime.Address). Create its cold backup on the Vault host with vault/backup-remote-vault.sh, then run this command with -DatabaseOnly. Refusing to archive stale local Vault storage."
}

if (-not $DatabaseOnly -and (Test-TcpPort -HostName '127.0.0.1' -Port 8300)) {
  throw 'Vault must be stopped for a consistent file-storage backup. Run operations\stop-stack.ps1 or stop the manually started Vault process first.'
}

foreach ($name in @('PGHOST', 'PGPORT', 'PGUSER', 'PGPASSWORD', 'PGDATABASE')) {
  if (-not $settings.ContainsKey($name) -or -not $settings[$name]) {
    throw "Required database setting is missing: $name"
  }
}

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupDirectory = Join-Path $OutputRoot $timestamp
New-Item -ItemType Directory -Path $backupDirectory -Force | Out-Null

$databaseBackupPath = Join-Path $backupDirectory "$($settings.PGDATABASE).dump"
$previousPgPassword = $env:PGPASSWORD

try {
  $env:PGPASSWORD = $settings.PGPASSWORD
  & $pgDumpPath `
    -h $settings.PGHOST `
    -p $settings.PGPORT `
    -U $settings.PGUSER `
    -d $settings.PGDATABASE `
    --format=custom `
    --no-owner `
    --no-privileges `
    --file=$databaseBackupPath

  if ($LASTEXITCODE -ne 0) {
    throw "pg_dump failed with exit code $LASTEXITCODE."
  }
} finally {
  if ($null -eq $previousPgPassword) {
    Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
  } else {
    $env:PGPASSWORD = $previousPgPassword
  }
}

$files = @(
  [pscustomobject]@{
    type = 'postgresql-custom-dump'
    path = (Split-Path -Leaf $databaseBackupPath)
    sha256 = (Get-FileHash -LiteralPath $databaseBackupPath -Algorithm SHA256).Hash
  }
)

if (-not $DatabaseOnly) {
  $vaultDataPath = Join-Path $script:ProjectRoot 'vault\data'
  $vaultBootstrapPath = Join-Path $script:ProjectRoot 'vault\runtime\bootstrap.encrypted.json'
  $vaultConfigPath = Join-Path $script:ProjectRoot 'vault\server.hcl'
  $vaultAuditPath = Join-Path $script:ProjectRoot 'vault\runtime\audit'

  foreach ($requiredPath in @($vaultDataPath, $vaultBootstrapPath, $vaultConfigPath)) {
    if (-not (Test-Path -LiteralPath $requiredPath)) {
      throw "Required Vault backup source was not found: $requiredPath"
    }
  }

  $stagingDirectory = Join-Path $backupDirectory 'vault-staging'
  $vaultArchivePath = Join-Path $backupDirectory 'vault-cold-backup.zip'
  New-Item -ItemType Directory -Path (Join-Path $stagingDirectory 'vault\runtime') -Force | Out-Null
  Copy-Item -LiteralPath $vaultDataPath -Destination (Join-Path $stagingDirectory 'vault\data') -Recurse
  Copy-Item -LiteralPath $vaultBootstrapPath -Destination (Join-Path $stagingDirectory 'vault\runtime\bootstrap.encrypted.json')
  Copy-Item -LiteralPath $vaultConfigPath -Destination (Join-Path $stagingDirectory 'vault\server.hcl')
  Compress-Archive -LiteralPath (Join-Path $stagingDirectory 'vault') -DestinationPath $vaultArchivePath -CompressionLevel Optimal

  $resolvedStagingDirectory = (Resolve-Path -LiteralPath $stagingDirectory).Path

  if (-not $resolvedStagingDirectory.StartsWith((Resolve-Path -LiteralPath $backupDirectory).Path, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Unexpected staging directory: $resolvedStagingDirectory"
  }

  Remove-Item -LiteralPath $resolvedStagingDirectory -Recurse -Force
  $files += [pscustomobject]@{
    type = 'vault-cold-file-storage'
    path = (Split-Path -Leaf $vaultArchivePath)
    sha256 = (Get-FileHash -LiteralPath $vaultArchivePath -Algorithm SHA256).Hash
  }

  if (Test-Path -LiteralPath $vaultAuditPath) {
    $vaultAuditArchivePath = Join-Path $backupDirectory 'vault-audit-log.zip'
    Compress-Archive -LiteralPath $vaultAuditPath -DestinationPath $vaultAuditArchivePath -CompressionLevel Optimal
    $files += [pscustomobject]@{
      type = 'vault-audit-log'
      path = (Split-Path -Leaf $vaultAuditArchivePath)
      sha256 = (Get-FileHash -LiteralPath $vaultAuditArchivePath -Algorithm SHA256).Hash
    }
  }
}

$manifest = @{
  formatVersion = 3
  createdAt = [DateTime]::UtcNow.ToString('o')
  database = $settings.PGDATABASE
  vaultIncluded = -not $DatabaseOnly
  files = $files
  note = 'Vault restore also requires the original backend/certs/server-key.pem kept in a separate secure PKI backup.'
  manifestSignature = 'RSA-SHA256 using backend/certs/server-key.pem'
}

$manifestPath = Join-Path $backupDirectory 'manifest.json'
$manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $manifestPath -Encoding utf8
$manifestSignaturePath = Join-Path $backupDirectory 'manifest.sig'
$manifestSignerPath = Join-Path $PSScriptRoot 'backup-manifest-signature.mjs'
$manifestSigningKeyPath = Join-Path $script:ProjectRoot 'backend\certs\server-key.pem'

foreach ($requiredSignaturePath in @($manifestSignerPath, $manifestSigningKeyPath)) {
  if (-not (Test-Path -LiteralPath $requiredSignaturePath -PathType Leaf)) {
    throw "Backup signature prerequisite was not found: $requiredSignaturePath"
  }
}

& node.exe $manifestSignerPath sign $manifestPath $manifestSigningKeyPath $manifestSignaturePath

if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $manifestSignaturePath -PathType Leaf)) {
  throw 'Backup manifest signing failed.'
}

Write-Output "Backup completed: $backupDirectory"
Write-Output 'Backup manifest signature created: manifest.sig'
Get-Content -LiteralPath $manifestPath
