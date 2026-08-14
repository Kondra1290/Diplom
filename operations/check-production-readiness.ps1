param(
  [string]$EnvironmentPath
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

if (-not $EnvironmentPath) {
  $EnvironmentPath = Join-Path $script:ProjectRoot 'backend\.env'
}

$issues = [System.Collections.Generic.List[string]]::new()
$resolvedEnvironmentPath = (Resolve-Path -LiteralPath $EnvironmentPath).Path
$settings = Import-EnvironmentSettings -Path $resolvedEnvironmentPath

function Add-ReadinessIssue {
  param([Parameter(Mandatory)][string]$Message)

  $script:issues.Add($Message)
}

function Require-ProductionSetting {
  param([Parameter(Mandatory)][string]$Name)

  if (-not $settings.ContainsKey($Name) -or -not $settings[$Name]) {
    Add-ReadinessIssue "Required production setting is missing or empty: $Name"
  }
}

foreach ($name in @(
  'NODE_ENV',
  'FRONTEND_ORIGINS',
  'HTTPS_KEY_PATH',
  'HTTPS_CERT_PATH',
  'HTTPS_CA_PATH',
  'LDAP_URL',
  'LDAP_CA_PATH',
  'LDAP_TLS_SERVER_NAME',
  'LDAP_MANAGEMENT_BIND_DN',
  'LDAP_MANAGEMENT_VAULT_MOUNT',
  'LDAP_MANAGEMENT_VAULT_PATH',
  'LDAP_MANAGEMENT_ROTATION_ENABLED',
  'LDAP_MANAGEMENT_ROTATE_ON_STARTUP',
  'LDAP_MANAGEMENT_ROTATION_INTERVAL_SECONDS',
  'OPA_URL',
  'OPA_CA_PATH',
  'OPA_CLIENT_CERT_PATH',
  'OPA_CLIENT_KEY_PATH',
  'VAULT_ADDR',
  'VAULT_ROLE_ID',
  'VAULT_SECRET_ID',
  'VAULT_ROTATION_ROLE_ID',
  'VAULT_ROTATION_SECRET_ID',
  'VAULT_CA_PATH',
  'PGHOST',
  'PGPORT',
  'PGUSER',
  'PGPASSWORD',
  'PGDATABASE',
  'DB_SYNCHRONIZE',
  'ACCESS_TARGET_ALLOWLIST',
  'ACCESS_TARGET_CA_PATH',
  'ACCESS_TARGET_CLIENT_CERT_PATH',
  'ACCESS_TARGET_CLIENT_KEY_PATH'
)) {
  Require-ProductionSetting -Name $name
}

if ($settings.NODE_ENV -ne 'production') {
  Add-ReadinessIssue 'NODE_ENV must be production.'
}

if ($settings.DB_SYNCHRONIZE -ne 'false') {
  Add-ReadinessIssue 'DB_SYNCHRONIZE must be false in production.'
}

if ($settings.LDAP_URL -notmatch '^ldaps://') {
  Add-ReadinessIssue 'LDAP_URL must use ldaps:// in production.'
}

if ($settings.LDAP_MANAGEMENT_BIND_DN -match '^\s*cn=admin(?:,|$)') {
  Add-ReadinessIssue 'LDAP_MANAGEMENT_BIND_DN must not use cn=admin.'
}

if ($settings.LDAP_MANAGEMENT_VAULT_PATH -eq 'ldap-management') {
  Add-ReadinessIssue 'The legacy LDAP RootDN Vault path must not be used.'
}

if ($settings.LDAP_MANAGEMENT_ROTATION_ENABLED -ne 'true') {
  Add-ReadinessIssue 'LDAP management credential rotation must be enabled.'
}

if ($settings.VAULT_ADDR -notmatch '^https://') {
  Add-ReadinessIssue 'VAULT_ADDR must use https:// in production.'
}

if ($settings.OPA_URL -notmatch '^https://') {
  Add-ReadinessIssue 'OPA_URL must use https:// in production.'
}

foreach ($target in @(
  $settings.ACCESS_TARGET_ALLOWLIST.Split(',') |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ }
)) {
  if ($target -notmatch '^[A-Za-z0-9.-]+:\d{1,5}$') {
    Add-ReadinessIssue "ACCESS_TARGET_ALLOWLIST contains an invalid host:port: $target"
  }
}

if ($settings.FRONTEND_ORIGINS -match '(^|,)\s*\*\s*(,|$)') {
  Add-ReadinessIssue 'FRONTEND_ORIGINS must not contain a wildcard.'
}

foreach ($origin in @(
  $settings.FRONTEND_ORIGINS.Split(',') |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ }
)) {
  $originUri = $null

  if (
    -not [Uri]::TryCreate($origin, [UriKind]::Absolute, [ref]$originUri) -or
    $originUri.Scheme -ne 'https' -or
    -not $originUri.Host -or
    $originUri.UserInfo -or
    $originUri.PathAndQuery -ne '/' -or
    $originUri.Fragment
  ) {
    Add-ReadinessIssue "FRONTEND_ORIGINS contains an invalid production origin: $origin"
  }
}

if ($settings.ContainsKey('VAULT_TOKEN') -and $settings.VAULT_TOKEN) {
  Add-ReadinessIssue 'VAULT_TOKEN must be empty; backend must authenticate through AppRole.'
}

$backendRoot = Join-Path $script:ProjectRoot 'backend'

foreach ($pathSettingName in @(
  'HTTPS_KEY_PATH',
  'HTTPS_CERT_PATH',
  'HTTPS_CA_PATH',
  'LDAP_CA_PATH',
  'OPA_CA_PATH',
  'OPA_CLIENT_CERT_PATH',
  'OPA_CLIENT_KEY_PATH',
  'VAULT_CA_PATH'
  'ACCESS_TARGET_CA_PATH'
  'ACCESS_TARGET_CLIENT_CERT_PATH'
  'ACCESS_TARGET_CLIENT_KEY_PATH'
)) {
  if ($settings.ContainsKey($pathSettingName) -and $settings[$pathSettingName]) {
    $configuredPath = $settings[$pathSettingName]
    $resolvedPath = if ([System.IO.Path]::IsPathRooted($configuredPath)) {
      $configuredPath
    } else {
      Join-Path $backendRoot $configuredPath
    }

    if (-not (Test-Path -LiteralPath $resolvedPath -PathType Leaf)) {
      Add-ReadinessIssue "File referenced by $pathSettingName was not found: $resolvedPath"
    }
  }
}

foreach ($buildArtifact in @(
  (Join-Path $backendRoot 'dist\main.js'),
  (Join-Path $script:ProjectRoot 'frontend\dist\index.html')
)) {
  if (-not (Test-Path -LiteralPath $buildArtifact -PathType Leaf)) {
    Add-ReadinessIssue "Production build artifact was not found: $buildArtifact"
  }
}

$resolvedHttpsKeyPath = $null

if ($settings.ContainsKey('HTTPS_KEY_PATH') -and $settings.HTTPS_KEY_PATH) {
  $resolvedHttpsKeyPath = if ([System.IO.Path]::IsPathRooted($settings.HTTPS_KEY_PATH)) {
    $settings.HTTPS_KEY_PATH
  } else {
    Join-Path $backendRoot $settings.HTTPS_KEY_PATH
  }
}

foreach ($sensitivePath in @($resolvedEnvironmentPath, $resolvedHttpsKeyPath)) {
  if (-not $sensitivePath -or -not (Test-Path -LiteralPath $sensitivePath -PathType Leaf)) {
    continue
  }

  $unsafeRules = @(
    (Get-Acl -LiteralPath $sensitivePath).Access |
      Where-Object {
        $_.AccessControlType -eq 'Allow' -and
        $_.IdentityReference.Value -match '(Everyone|Authenticated Users|BUILTIN\\Users)$' -and
        ($_.FileSystemRights.ToString() -match '(Write|Modify|FullControl)')
      }
  )

  if ($unsafeRules.Count -gt 0) {
    Add-ReadinessIssue "Sensitive file grants broad write access: $sensitivePath"
  }
}

if ($issues.Count -gt 0) {
  $numberedIssues = for ($index = 0; $index -lt $issues.Count; $index++) {
    "$($index + 1). $($issues[$index])"
  }

  throw "Production readiness check failed:`n$($numberedIssues -join "`n")"
}

Write-Output 'Production readiness check passed.'
