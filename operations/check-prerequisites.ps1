param(
  [switch]$SkipFrontend,
  [switch]$ForSecurityTests,
  [string]$ProjectRootOverride
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

if ($ProjectRootOverride) {
  $script:ProjectRoot = [System.IO.Path]::GetFullPath($ProjectRootOverride)
  $script:RuntimeDirectory = Join-Path $script:ProjectRoot 'backend\.temp\stack'
  $script:LogDirectory = Join-Path $script:ProjectRoot 'backend\logs\stack'
  $script:StatePath = Join-Path $script:RuntimeDirectory 'processes.json'
}

$issues = [System.Collections.Generic.List[string]]::new()

function Add-PrerequisiteIssue {
  param(
    [Parameter(Mandatory)]
    [string]$Message
  )

  $script:issues.Add($Message)
}

function Require-File {
  param(
    [Parameter(Mandatory)]
    [string]$Path,

    [Parameter(Mandatory)]
    [string]$Description
  )

  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    Add-PrerequisiteIssue "$Description was not found: $Path"
  }
}

function Resolve-BackendPath {
  param(
    [Parameter(Mandatory)]
    [string]$Path
  )

  if ([System.IO.Path]::IsPathRooted($Path)) {
    return $Path
  }

  return Join-Path (Join-Path $script:ProjectRoot 'backend') $Path
}

$environmentPath = Join-Path $script:ProjectRoot 'backend\.env'
$opaExecutable = Join-Path $script:ProjectRoot 'opa\opa.exe'
$vaultExecutable = Join-Path $script:ProjectRoot 'vault\vault.exe'
$vaultConfiguration = Join-Path $script:ProjectRoot 'vault\server.hcl'
$vaultDataDirectory = Join-Path $script:ProjectRoot 'vault\data'
$vaultBootstrap = Join-Path $script:ProjectRoot 'vault\runtime\bootstrap.encrypted.json'
$backendDependencies = Join-Path $script:ProjectRoot 'backend\node_modules\@nestjs\core\package.json'
$frontendDependencies = Join-Path $script:ProjectRoot 'frontend\node_modules\vite\package.json'

if (-not (Get-Command node.exe -ErrorAction SilentlyContinue)) {
  Add-PrerequisiteIssue 'Node.js was not found in PATH.'
}

if (-not (Get-Command npm.cmd -ErrorAction SilentlyContinue)) {
  Add-PrerequisiteIssue 'npm.cmd was not found in PATH.'
}

if (-not (Get-Service -Name 'postgresql-x64-18' -ErrorAction SilentlyContinue)) {
  Add-PrerequisiteIssue 'Windows service postgresql-x64-18 was not found.'
}

Require-File -Path $environmentPath -Description 'Backend environment file'
Require-File -Path $vaultExecutable -Description 'Vault executable'
Require-File -Path $vaultBootstrap -Description 'Encrypted Vault bootstrap'
Require-File -Path $opaExecutable -Description 'OPA executable'
Require-File -Path $backendDependencies -Description 'Backend dependencies'

$vaultIsLocal = $true
if (Test-Path -LiteralPath $environmentPath -PathType Leaf) {
  $earlySettings = Import-EnvironmentSettings -Path $environmentPath
  if ($earlySettings.ContainsKey('VAULT_ADDR') -and $earlySettings.VAULT_ADDR) {
    try {
      $vaultUri = [Uri]$earlySettings.VAULT_ADDR
      $vaultIsLocal = $vaultUri.Host.ToLowerInvariant() -in @('127.0.0.1', 'localhost', '::1')
    } catch {
      Add-PrerequisiteIssue 'VAULT_ADDR is not a valid URI.'
    }
  }
}

if ($vaultIsLocal) {
  Require-File -Path $vaultConfiguration -Description 'Vault configuration'
  if (-not (Test-Path -LiteralPath $vaultDataDirectory -PathType Container)) {
    Add-PrerequisiteIssue "Vault file storage was not found: $vaultDataDirectory"
  }
}

if (-not $SkipFrontend) {
  Require-File -Path $frontendDependencies -Description 'Frontend dependencies'
}

if (Test-Path -LiteralPath $environmentPath -PathType Leaf) {
  $settings = Import-EnvironmentSettings -Path $environmentPath
  $requiredSettings = @(
    'NODE_ENV',
    'FRONTEND_ORIGINS',
    'HTTPS_KEY_PATH',
    'HTTPS_CERT_PATH',
    'HTTPS_CA_PATH',
    'LDAP_URL',
    'LDAP_BASE_DN',
    'LDAP_USERS_DN',
    'LDAP_GROUPS_DN',
    'LDAP_PRIVILEGED_RESOURCE_GROUP',
    'LDAP_MANAGEMENT_GROUP',
    'LDAP_EMPLOYEE_GROUP',
    'LDAP_GRAFANA_GROUP',
    'LDAP_MANAGEMENT_BIND_DN',
    'LDAP_MANAGEMENT_VAULT_MOUNT',
    'LDAP_MANAGEMENT_VAULT_PATH',
    'LDAP_MANAGEMENT_ROTATION_ENABLED',
    'LDAP_MANAGEMENT_ROTATE_ON_STARTUP',
    'LDAP_MANAGEMENT_ROTATION_INTERVAL_SECONDS',
    'LDAP_CA_PATH',
    'LDAP_TLS_SERVER_NAME',
    'OPA_URL',
    'OPA_CA_PATH',
    'OPA_CLIENT_CERT_PATH',
    'OPA_CLIENT_KEY_PATH',
    'VAULT_ADDR',
    'VAULT_CLIENT_CIDRS',
    'VAULT_ROLE_ID',
    'VAULT_ROTATION_ROLE_ID',
    'VAULT_CA_PATH',
    'VAULT_SECRET_MOUNT',
    'VAULT_SECRET_PATH',
    'PGHOST',
    'PGPORT',
    'PGUSER',
    'PGPASSWORD',
    'PGDATABASE',
    'POSTGRES_RESOURCE_HOST',
    'POSTGRES_RESOURCE_PORT',
    'DB_SYNCHRONIZE',
    'ACCESS_TARGET_ALLOWLIST',
    'ACCESS_TARGET_CA_PATH',
    'ACCESS_TARGET_CLIENT_CERT_PATH',
    'ACCESS_TARGET_CLIENT_KEY_PATH'
  )

  foreach ($settingName in $requiredSettings) {
    if (-not $settings.ContainsKey($settingName) -or -not $settings[$settingName]) {
      Add-PrerequisiteIssue "Required backend setting is missing or empty: $settingName"
    }
  }

  foreach ($pathSettingName in @('HTTPS_KEY_PATH', 'HTTPS_CERT_PATH', 'HTTPS_CA_PATH', 'LDAP_CA_PATH', 'OPA_CA_PATH', 'OPA_CLIENT_CERT_PATH', 'OPA_CLIENT_KEY_PATH', 'VAULT_CA_PATH', 'ACCESS_TARGET_CA_PATH', 'ACCESS_TARGET_CLIENT_CERT_PATH', 'ACCESS_TARGET_CLIENT_KEY_PATH')) {
    if ($settings.ContainsKey($pathSettingName) -and $settings[$pathSettingName]) {
      $resolvedPath = Resolve-BackendPath -Path $settings[$pathSettingName]
      Require-File -Path $resolvedPath -Description "File referenced by $pathSettingName"
    }
  }

  if ($settings.ContainsKey('PORT') -and $settings.PORT -and $settings.PORT -ne '3000') {
    Add-PrerequisiteIssue 'operations scripts currently require PORT=3000.'
  }
}

if ($ForSecurityTests) {
  foreach ($certificateName in @(
    'ivanov-cert.pem',
    'ivanov-key.pem',
    'petrov-cert.pem',
    'petrov-key.pem',
    'unknown-user-cert.pem',
    'unknown-user-key.pem'
  )) {
    Require-File `
      -Path (Join-Path $script:ProjectRoot "backend\certs\$certificateName") `
      -Description 'Security-test certificate material'
  }
}

if ($issues.Count -gt 0) {
  $numberedIssues = for ($index = 0; $index -lt $issues.Count; $index++) {
    "$($index + 1). $($issues[$index])"
  }

  throw "Local prerequisites are incomplete:`n$($numberedIssues -join "`n")"
}

Write-Output 'Local prerequisites are ready.'
