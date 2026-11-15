param(
  [ValidateRange(1024, 65535)]
  [int]$Port = 3545,
  [ValidateRange(1024, 65535)]
  [int]$BrowserPortalPort = 3001,
  [string]$ListenHost = '0.0.0.0',
  [string]$PublicHost = '127.0.0.1',
  [switch]$RequireTrustedDevice
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$projectRoot = Split-Path -Parent $PSScriptRoot
$environmentPath = Join-Path $projectRoot 'backend\.env'
if (-not (Test-Path -LiteralPath $environmentPath -PathType Leaf)) {
  throw "Backend environment file was not found: $environmentPath"
}

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupPath = "$environmentPath.backup-$timestamp"
Copy-Item -LiteralPath $environmentPath -Destination $backupPath

$updates = [ordered]@{
  DEVICE_MTLS_PORT = [string]$Port
  DEVICE_MTLS_HOST = $ListenHost
  DEVICE_MTLS_CA_PATH = 'certs/ca-cert.pem'
  DEVICE_MTLS_USER_LOGIN_URL = "https://${PublicHost}:3000/ldap/device-login"
  TRUSTED_USER_PORTAL_HOST = '::'
  TRUSTED_BROWSER_PORTAL_PORT = [string]$BrowserPortalPort
  TRUSTED_BROWSER_PORTAL_HOST = '::'
  TRUSTED_DEVICE_AUTH_REQUIRED = $(if ($RequireTrustedDevice) { 'true' } else { 'false' })
  TRUSTED_DEVICE_GRANT_TTL_SECONDS = '180'
  TRUSTED_DEVICE_GRANT_COOKIE = 'pam_device_grant'
  TRUSTED_DEVICE_SESSION_TTL_MINUTES = '480'
  TRUSTED_DEVICE_BROWSER_HANDOFF_TTL_SECONDS = '60'
  TRUSTED_DEVICE_SESSION_COOKIE = 'pam_device_session'
  TRUSTED_WORKSTATION_ENTRY_URL = "https://${PublicHost}:5173/"
}

$seen = @{}
$lines = [System.Collections.Generic.List[string]]::new()
foreach ($line in [IO.File]::ReadAllLines($environmentPath)) {
  if ($line -match '^\s*([^#=\s]+)\s*=') {
    $name = $matches[1]
    if ($updates.Contains($name)) {
      if (-not $seen.ContainsKey($name)) {
        $lines.Add("$name=$($updates[$name])")
        $seen[$name] = $true
      }
      continue
    }
  }
  $lines.Add($line)
}
foreach ($entry in $updates.GetEnumerator()) {
  if (-not $seen.ContainsKey($entry.Key)) {
    $lines.Add("$($entry.Key)=$($entry.Value)")
  }
}
[IO.File]::WriteAllLines(
  $environmentPath,
  $lines,
  [Text.UTF8Encoding]::new($false)
)

Write-Output "Environment backup created: $backupPath"
Write-Output "Device mTLS endpoint: https://${PublicHost}:$Port/device-auth/start"
Write-Output "Certificate-independent browser portal: https://${PublicHost}:$BrowserPortalPort"
Write-Output "Trusted-device enforcement enabled: $([bool]$RequireTrustedDevice)"
