[CmdletBinding()]
param(
  [string]$Superuser = 'postgres',
  [switch]$SkipPostgresCleanup,
  [switch]$SkipVaultCleanup
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $projectRoot 'operations\common.ps1')

$administrator = [Security.Principal.WindowsPrincipal]::new(
  [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $administrator) {
  throw 'Run this cleanup from an elevated PowerShell window.'
}

$settings = Import-EnvironmentSettings -Path (Join-Path $projectRoot 'backend\.env')
$psqlPath = 'C:\Program Files\PostgreSQL\18\bin\psql.exe'
$cleanupPath = Join-Path $PSScriptRoot 'postgres-static-account-cleanup.sql'
$vaultCleanupPath = Join-Path $projectRoot 'vault\remove-resource.mjs'

if ($SkipPostgresCleanup -and $SkipVaultCleanup) {
  throw 'At least one cleanup operation must be enabled.'
}

if (-not $SkipPostgresCleanup) {
  foreach ($requiredSetting in @('POSTGRES_RESOURCE_HOST', 'POSTGRES_RESOURCE_PORT')) {
    if (-not $settings[$requiredSetting]) {
      throw "Required setting is missing: $requiredSetting"
    }
  }
  if (-not (Test-Path -LiteralPath $psqlPath)) {
    throw "psql was not found: $psqlPath"
  }
}

$securePassword = $null
$pointer = [IntPtr]::Zero
$previousPassword = $env:PGPASSWORD

try {
  if (-not $SkipPostgresCleanup) {
    $securePassword = Read-Host "Password for PostgreSQL role $Superuser" -AsSecureString
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePassword)
    $env:PGPASSWORD = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    Set-LibpqTlsEnvironment -Settings $settings -Prefix 'POSTGRES_RESOURCE_SSL'
    & $psqlPath -X -v ON_ERROR_STOP=1 -h $settings['POSTGRES_RESOURCE_HOST'] -p $settings['POSTGRES_RESOURCE_PORT'] -U $Superuser -d postgres -f $cleanupPath
    if ($LASTEXITCODE -ne 0) {
      throw "PostgreSQL cleanup failed with exit code $LASTEXITCODE."
    }
    Write-Output 'Retired PostgreSQL temporary-account objects were removed.'
  }

  if (-not $SkipVaultCleanup) {
    & (Get-Command node.exe).Source $vaultCleanupPath --mount secret --path postgres-demo/jit-manager
    if ($LASTEXITCODE -ne 0) {
      throw "Vault cleanup failed with exit code $LASTEXITCODE."
    }
    Write-Output 'Retired PostgreSQL manager secret was removed from Vault.'
  }
} finally {
  if ($pointer -ne [IntPtr]::Zero) {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
  }
  $securePassword = $null
  if ($null -eq $previousPassword) {
    Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
  } else {
    $env:PGPASSWORD = $previousPassword
  }
}
