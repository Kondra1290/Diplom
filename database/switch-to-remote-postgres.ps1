param(
  [string]$HostAddress = '192.168.56.11',
  [Alias('Port')]
  [int]$PamPort = 5432,
  [int]$ResourcePort = 5433,
  [string]$ServerName = 'postgres.corp.test',
  [string[]]$RequiredExistingEndpoints = @('192.168.56.11:8443')
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$backendRoot = Join-Path $projectRoot 'backend'
$environmentPath = Join-Path $backendRoot '.env'

if (-not (Test-Path -LiteralPath $environmentPath -PathType Leaf)) {
  throw "Backend environment file was not found: $environmentPath"
}

if ($HostAddress -notmatch '^[A-Za-z0-9.-]+$') {
  throw 'HostAddress contains unsupported characters.'
}

if ($PamPort -eq $ResourcePort) {
  throw 'PamPort and ResourcePort must be different.'
}

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupPath = Join-Path $backendRoot ".env.backup-$timestamp"
Copy-Item -LiteralPath $environmentPath -Destination $backupPath

$lines = [Collections.Generic.List[string]]::new()
Get-Content -LiteralPath $environmentPath | ForEach-Object { [void]$lines.Add($_) }

function Set-EnvironmentValue {
  param(
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][AllowEmptyString()][string]$Value
  )

  $pattern = "^$([regex]::Escape($Name))="
  for ($index = 0; $index -lt $lines.Count; $index++) {
    if ($lines[$index] -match $pattern) {
      $lines[$index] = "$Name=$Value"
      return
    }
  }

  [void]$lines.Add("$Name=$Value")
}

$settings = @{
  PGHOST = $HostAddress
  PGPORT = [string]$PamPort
  PGSSL_MODE = 'verify-full'
  PGSSL_CA_PATH = 'certs/postgres-ca-cert.pem'
  PGSSL_CERT_PATH = 'certs/postgres-client-cert.pem'
  PGSSL_KEY_PATH = 'certs/postgres-client-key.pem'
  PGSSL_SERVER_NAME = $ServerName
  POSTGRES_RESOURCE_HOST = $HostAddress
  POSTGRES_RESOURCE_PORT = [string]$ResourcePort
  POSTGRES_RESOURCE_SSL_MODE = 'verify-full'
  POSTGRES_RESOURCE_SSL_CA_PATH = 'certs/postgres-ca-cert.pem'
  POSTGRES_RESOURCE_SSL_CERT_PATH = 'certs/postgres-client-cert.pem'
  POSTGRES_RESOURCE_SSL_KEY_PATH = 'certs/postgres-client-key.pem'
  POSTGRES_RESOURCE_SSL_SERVER_NAME = $ServerName
}

foreach ($entry in $settings.GetEnumerator()) {
  Set-EnvironmentValue -Name $entry.Key -Value $entry.Value
}

$allowlistLine = $lines | Where-Object { $_ -match '^ACCESS_TARGET_ALLOWLIST=' } | Select-Object -First 1
$allowlist = [Collections.Generic.List[string]]::new()
if ($allowlistLine) {
  $allowlistLine.Substring('ACCESS_TARGET_ALLOWLIST='.Length).Split(',') |
    ForEach-Object { $_.Trim() } |
    Where-Object {
      if (
        $_ -match '^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+):(\d{1,5})$' -and
        [int]$matches[2] -ge 1 -and
        [int]$matches[2] -le 65535
      ) {
        return $true
      }

      if ($_) {
        Write-Warning "Ignoring malformed allowlist entry: $_"
      }
      return $false
    } |
    ForEach-Object { [void]$allowlist.Add($_) }
}
$pamDatabaseEndpoint = "${HostAddress}:$PamPort"
$resourceDatabaseEndpoint = "${HostAddress}:$ResourcePort"
$RequiredExistingEndpoints | Where-Object { $_ } | ForEach-Object {
  if (-not $allowlist.Contains($_)) {
    [void]$allowlist.Add($_)
  }
}
for ($index = $allowlist.Count - 1; $index -ge 0; $index--) {
  if ($allowlist[$index].Equals($pamDatabaseEndpoint, [StringComparison]::OrdinalIgnoreCase)) {
    $allowlist.RemoveAt($index)
  }
}
if (-not $allowlist.Contains($resourceDatabaseEndpoint)) {
  [void]$allowlist.Add($resourceDatabaseEndpoint)
}
Set-EnvironmentValue -Name 'ACCESS_TARGET_ALLOWLIST' -Value (($allowlist | Select-Object -Unique) -join ',')

[IO.File]::WriteAllLines(
  $environmentPath,
  $lines,
  [Text.UTF8Encoding]::new($false)
)

Write-Output "Environment backup created: $backupPath"
Write-Output "PGHOST=$HostAddress"
Write-Output "PGPORT=$PamPort"
Write-Output "POSTGRES_RESOURCE_HOST=$HostAddress"
Write-Output "POSTGRES_RESOURCE_PORT=$ResourcePort"
Write-Output 'PGSSL_MODE=verify-full'
Write-Output 'POSTGRES_RESOURCE_SSL_MODE=verify-full'
Write-Output "PAM database is not a permitted target: $pamDatabaseEndpoint"
Write-Output "PostgreSQL target allowlisted: $resourceDatabaseEndpoint"
Write-Output 'Passwords and private key values were not printed or changed.'
