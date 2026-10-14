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
  'VAULT_ROTATION_ROLE_ID',
  'VAULT_CA_PATH',
  'PGHOST',
  'PGPORT',
  'PGUSER',
  'PGPASSWORD',
  'PGDATABASE',
  'PGSSL_MODE',
  'POSTGRES_RESOURCE_HOST',
  'POSTGRES_RESOURCE_PORT',
  'POSTGRES_RESOURCE_SSL_MODE',
  'DB_SYNCHRONIZE',
  'ACCESS_TARGET_ALLOWLIST',
  'ACCESS_TARGET_CA_PATH',
  'ACCESS_TARGET_CLIENT_CERT_PATH',
  'ACCESS_TARGET_CLIENT_KEY_PATH'
  'ACCESS_SESSION_AUTHORIZATION_CACHE_MS'
)) {
  Require-ProductionSetting -Name $name
}

if (-not (($settings.ENROLLMENT_AGENT_PORT) -or ($settings.STATION_BOOTSTRAP_PORT))) {
  Add-ReadinessIssue 'Required production setting is missing: ENROLLMENT_AGENT_PORT'
}
if (-not (($settings.ENROLLMENT_AGENT_PUBLIC_URL) -or ($settings.STATION_BOOTSTRAP_PUBLIC_URL))) {
  Add-ReadinessIssue 'Required production setting is missing: ENROLLMENT_AGENT_PUBLIC_URL'
}

if ($settings.NODE_ENV -ne 'production') {
  Add-ReadinessIssue 'NODE_ENV must be production.'
}

if ($settings.DB_SYNCHRONIZE -ne 'false') {
  Add-ReadinessIssue 'DB_SYNCHRONIZE must be false in production.'
}

foreach ($legacySecretIdName in @('VAULT_SECRET_ID', 'VAULT_ROTATION_SECRET_ID')) {
  if ($settings.ContainsKey($legacySecretIdName) -and $settings[$legacySecretIdName]) {
    Add-ReadinessIssue "$legacySecretIdName must not be stored in backend/.env. Use a one-time Vault response-wrapped SecretID during stack startup."
  }
}

$authorizationCacheMs = 0
if (
  -not [int]::TryParse(
    $settings.ACCESS_SESSION_AUTHORIZATION_CACHE_MS,
    [ref]$authorizationCacheMs
  ) -or
  $authorizationCacheMs -lt 0 -or
  $authorizationCacheMs -gt 5000
) {
  Add-ReadinessIssue 'ACCESS_SESSION_AUTHORIZATION_CACHE_MS must be an integer between 0 and 5000.'
}

$loopbackHosts = @('127.0.0.1', 'localhost', '::1')

if ($settings.PGSSL_MODE -notin @('disable', 'verify-full')) {
  Add-ReadinessIssue 'PGSSL_MODE must be disable or verify-full.'
}

if (
  $settings.PGSSL_MODE -eq 'disable' -and
  $settings.PGHOST.Trim().ToLowerInvariant() -notin $loopbackHosts
) {
  Add-ReadinessIssue 'PGSSL_MODE=verify-full is required for a non-loopback PostgreSQL host.'
}

if ($settings.PGSSL_MODE -eq 'verify-full' -and -not $settings.PGSSL_CA_PATH) {
  Add-ReadinessIssue 'PGSSL_CA_PATH is required when PGSSL_MODE=verify-full.'
}

$pamDatabasePort = 0
$resourceDatabasePort = 0
if (-not [int]::TryParse($settings.PGPORT, [ref]$pamDatabasePort) -or $pamDatabasePort -lt 1 -or $pamDatabasePort -gt 65535) {
  Add-ReadinessIssue 'PGPORT must be a valid TCP port.'
}
if (-not [int]::TryParse($settings.POSTGRES_RESOURCE_PORT, [ref]$resourceDatabasePort) -or $resourceDatabasePort -lt 1 -or $resourceDatabasePort -gt 65535) {
  Add-ReadinessIssue 'POSTGRES_RESOURCE_PORT must be a valid TCP port.'
}

$pamDatabaseAuthority = "$($settings.PGHOST.Trim().ToLowerInvariant()):$pamDatabasePort"
$resourceDatabaseAuthority = "$($settings.POSTGRES_RESOURCE_HOST.Trim().ToLowerInvariant()):$resourceDatabasePort"
if ($pamDatabaseAuthority -eq $resourceDatabaseAuthority) {
  Add-ReadinessIssue 'PAM PostgreSQL and protected PostgreSQL resource must use different host:port endpoints.'
}

if ($settings.POSTGRES_RESOURCE_SSL_MODE -notin @('disable', 'verify-full')) {
  Add-ReadinessIssue 'POSTGRES_RESOURCE_SSL_MODE must be disable or verify-full.'
}

if (
  $settings.POSTGRES_RESOURCE_SSL_MODE -eq 'verify-full' -and
  -not $settings.POSTGRES_RESOURCE_SSL_CA_PATH
) {
  Add-ReadinessIssue 'POSTGRES_RESOURCE_SSL_CA_PATH is required when POSTGRES_RESOURCE_SSL_MODE=verify-full.'
}

if (
  $settings.POSTGRES_RESOURCE_SSL_MODE -eq 'disable' -and
  $settings.POSTGRES_RESOURCE_HOST.Trim().ToLowerInvariant() -notin $loopbackHosts
) {
  Add-ReadinessIssue 'POSTGRES_RESOURCE_SSL_MODE=verify-full is required for a non-loopback PostgreSQL resource host.'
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

$allowedTargetAuthorities = @(
  $settings.ACCESS_TARGET_ALLOWLIST.Split(',') |
    ForEach-Object { $_.Trim().ToLowerInvariant() } |
    Where-Object { $_ }
)
if ($resourceDatabaseAuthority -notin $allowedTargetAuthorities) {
  Add-ReadinessIssue 'ACCESS_TARGET_ALLOWLIST must contain the protected PostgreSQL resource endpoint.'
}
if ($pamDatabaseAuthority -in $allowedTargetAuthorities) {
  Add-ReadinessIssue 'ACCESS_TARGET_ALLOWLIST must not contain the PAM PostgreSQL endpoint.'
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
  'PGSSL_CA_PATH'
  'PGSSL_CERT_PATH'
  'PGSSL_KEY_PATH'
  'POSTGRES_RESOURCE_SSL_CA_PATH'
  'POSTGRES_RESOURCE_SSL_CERT_PATH'
  'POSTGRES_RESOURCE_SSL_KEY_PATH'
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

$sensitivePaths = [System.Collections.Generic.List[string]]::new()
$sensitivePaths.Add($resolvedEnvironmentPath)

foreach ($sensitiveSetting in @(
  'HTTPS_KEY_PATH',
  'OPA_CLIENT_KEY_PATH',
  'ACCESS_TARGET_CLIENT_KEY_PATH',
  'PGSSL_KEY_PATH',
  'POSTGRES_RESOURCE_SSL_KEY_PATH'
)) {
  if (-not $settings.ContainsKey($sensitiveSetting) -or -not $settings[$sensitiveSetting]) {
    continue
  }

  $sensitivePaths.Add($(if ([System.IO.Path]::IsPathRooted($settings[$sensitiveSetting])) {
    $settings[$sensitiveSetting]
  } else {
    Join-Path $backendRoot $settings[$sensitiveSetting]
  }))
}

foreach ($projectSensitivePath in @(
  (Join-Path $script:ProjectRoot 'backend\certs\ca-key.pem'),
  (Join-Path $script:ProjectRoot 'vault\runtime\bootstrap.encrypted.json')
)) {
  $sensitivePaths.Add($projectSensitivePath)
}

$approvedSensitiveFileOwner = (Get-Acl -LiteralPath $resolvedEnvironmentPath).Owner
$approvedSensitiveFileOwnerSid = [System.Security.Principal.NTAccount]::new(
  $approvedSensitiveFileOwner
).Translate([System.Security.Principal.SecurityIdentifier]).Value

foreach ($sensitivePath in $sensitivePaths) {
  if (-not $sensitivePath -or -not (Test-Path -LiteralPath $sensitivePath -PathType Leaf)) {
    continue
  }

  $allowedSensitiveFileSids = [System.Collections.Generic.HashSet[string]]::new(
    [System.StringComparer]::OrdinalIgnoreCase
  )
  [void]$allowedSensitiveFileSids.Add('S-1-5-18')
  [void]$allowedSensitiveFileSids.Add('S-1-5-32-544')
  [void]$allowedSensitiveFileSids.Add($approvedSensitiveFileOwnerSid)
  $sensitiveAcl = Get-Acl -LiteralPath $sensitivePath

  try {
    $actualOwnerSid = [System.Security.Principal.NTAccount]::new(
      $sensitiveAcl.Owner
    ).Translate([System.Security.Principal.SecurityIdentifier]).Value
    if ($actualOwnerSid -ne $approvedSensitiveFileOwnerSid) {
      Add-ReadinessIssue "Sensitive file owner differs from $approvedSensitiveFileOwner`: $sensitivePath"
    }
  } catch {
    Add-ReadinessIssue "Could not resolve the owner of sensitive file: $sensitivePath"
  }

  if (
    $settings.ContainsKey('SENSITIVE_FILE_ALLOWED_SIDS') -and
    $settings['SENSITIVE_FILE_ALLOWED_SIDS']
  ) {
    foreach ($configuredSid in $settings['SENSITIVE_FILE_ALLOWED_SIDS'].Split(',')) {
      if ($configuredSid.Trim()) {
        [void]$allowedSensitiveFileSids.Add($configuredSid.Trim())
      }
    }
  }

  $unsafeRules = @($sensitiveAcl.Access | Where-Object {
    if (
      $_.AccessControlType -ne 'Allow' -or
      $_.FileSystemRights.ToString() -notmatch '(Read|Write|Modify|FullControl)'
    ) {
      return $false
    }

    try {
      $sid = $_.IdentityReference.Translate(
        [System.Security.Principal.SecurityIdentifier]
      ).Value
    } catch {
      $sid = $_.IdentityReference.Value
    }

    return -not $allowedSensitiveFileSids.Contains($sid)
  })

  if ($unsafeRules.Count -gt 0) {
    $unsafeIdentities = ($unsafeRules | ForEach-Object {
      $_.IdentityReference.Value
    } | Sort-Object -Unique) -join ', '
    Add-ReadinessIssue "Sensitive file grants access to an unapproved identity: $sensitivePath ($unsafeIdentities)"
  }
}

if ($issues.Count -gt 0) {
  $numberedIssues = for ($index = 0; $index -lt $issues.Count; $index++) {
    "$($index + 1). $($issues[$index])"
  }

  throw "Production readiness check failed:`n$($numberedIssues -join "`n")"
}

Write-Output 'Production readiness check passed.'
