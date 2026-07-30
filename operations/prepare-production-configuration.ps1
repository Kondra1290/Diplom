[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [string]$FrontendOrigins,

  [string]$EnvironmentPath,

  [switch]$Apply
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

if (-not $EnvironmentPath) {
  $EnvironmentPath = Join-Path $script:ProjectRoot 'backend\.env'
}

$resolvedEnvironmentPath = (Resolve-Path -LiteralPath $EnvironmentPath).Path
$originValues = @(
  $FrontendOrigins.Split(',') |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ }
)

if ($originValues.Count -eq 0) {
  throw 'At least one frontend origin is required.'
}

foreach ($origin in $originValues) {
  $uri = $null

  if (
    -not [Uri]::TryCreate($origin, [UriKind]::Absolute, [ref]$uri) -or
    $uri.Scheme -ne 'https' -or
    -not $uri.Host -or
    $uri.UserInfo -or
    $uri.PathAndQuery -ne '/' -or
    $uri.Fragment
  ) {
    throw "Production frontend origin must be an HTTPS origin without a path: $origin"
  }
}

$normalizedOrigins = $originValues -join ','
$updates = [ordered]@{
  NODE_ENV = 'production'
  DB_SYNCHRONIZE = 'false'
  FRONTEND_ORIGINS = $normalizedOrigins
}
$originalLines = @(Get-Content -LiteralPath $resolvedEnvironmentPath -Encoding utf8)
$updatedLines = [System.Collections.Generic.List[string]]::new()
$updatedKeys = [System.Collections.Generic.HashSet[string]]::new(
  [StringComparer]::OrdinalIgnoreCase
)

foreach ($line in $originalLines) {
  if ($line -match '^\s*([^#=\s]+)\s*=') {
    $key = $matches[1]

    if ($updates.Contains($key)) {
      if ($updatedKeys.Add($key)) {
        $updatedLines.Add("$key=$($updates[$key])")
      }

      continue
    }
  }

  $updatedLines.Add($line)
}

foreach ($key in $updates.Keys) {
  if ($updatedKeys.Add($key)) {
    $updatedLines.Add("$key=$($updates[$key])")
  }
}

Write-Output 'Production configuration changes:'
$updates.GetEnumerator() | ForEach-Object {
  Write-Output "  $($_.Key)=$($_.Value)"
}

if (-not $Apply) {
  Write-Output 'Preview only: backend/.env was not changed.'
  Write-Output 'Run again with -Apply after stopping backend.'
  exit 0
}

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupPath = "$resolvedEnvironmentPath.backup-$timestamp"
$temporaryPath = "$resolvedEnvironmentPath.production-$([Guid]::NewGuid().ToString('N')).tmp"

Copy-Item -LiteralPath $resolvedEnvironmentPath -Destination $backupPath

try {
  $updatedLines | Set-Content -LiteralPath $temporaryPath -Encoding utf8
  Move-Item -LiteralPath $temporaryPath -Destination $resolvedEnvironmentPath -Force
} catch {
  if (Test-Path -LiteralPath $temporaryPath) {
    Remove-Item -LiteralPath $temporaryPath -Force
  }

  Copy-Item -LiteralPath $backupPath -Destination $resolvedEnvironmentPath -Force
  throw
}

Write-Output "Environment backup created: $backupPath"
Write-Output "Production settings applied: $resolvedEnvironmentPath"
Write-Output 'Run operations\check-production-readiness.ps1 before starting backend.'
