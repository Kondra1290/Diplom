param(
  [string]$BackupDirectory,
  [int]$TargetRtoMinutes = 30,
  [int]$TargetRpoMinutes = 1440,
  [string]$MaintenanceUser,
  [securestring]$MaintenancePassword,
  [switch]$RunLiveSecuritySuite
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'common.ps1')

if ($TargetRtoMinutes -lt 1 -or $TargetRpoMinutes -lt 1) {
  throw 'RTO and RPO targets must be positive minute values.'
}

if (-not $BackupDirectory) {
  $latest = Get-ChildItem -LiteralPath (Join-Path $script:ProjectRoot 'backups') -Directory -ErrorAction Stop | Sort-Object Name -Descending | Select-Object -First 1
  if (-not $latest) { throw 'No backup directory was found.' }
  $BackupDirectory = $latest.FullName
}

$resolvedBackup = (Resolve-Path -LiteralPath $BackupDirectory).Path
$manifestPath = Join-Path $resolvedBackup 'manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
  throw "Backup manifest was not found: $manifestPath"
}

$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$backupCreatedAt = [DateTimeOffset]::Parse([string]$manifest.createdAt)
$startedAt = [DateTimeOffset]::UtcNow
$rpoMinutes = [Math]::Round(($startedAt - $backupCreatedAt).TotalMinutes, 2)
$stopwatch = [Diagnostics.Stopwatch]::StartNew()
$status = 'FAILED'
$failure = $null
$liveSecuritySuite = 'NOT_REQUESTED'

try {
  $restoreParameters = @{ BackupDirectory = $resolvedBackup }
  if ($MaintenanceUser) { $restoreParameters.MaintenanceUser = $MaintenanceUser }
  if ($MaintenancePassword) { $restoreParameters.MaintenancePassword = $MaintenancePassword }
  & (Join-Path $PSScriptRoot 'test-restore.ps1') @restoreParameters
  if ($RunLiveSecuritySuite) {
    Push-Location (Join-Path $script:ProjectRoot 'backend')
    try {
      & npm.cmd run test:security
      if ($LASTEXITCODE -ne 0) {
        throw "Live security suite failed with exit code $LASTEXITCODE."
      }
      $liveSecuritySuite = 'PASSED'
    } finally {
      Pop-Location
    }
  }
  $status = 'PASSED'
} catch {
  $failure = $_.Exception.Message
  throw
} finally {
  $stopwatch.Stop()
  $reportDirectory = Join-Path $script:ProjectRoot 'reports\recovery-drills'
  New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
  $report = [ordered]@{
    drillId = [guid]::NewGuid().ToString()
    startedAt = $startedAt.ToString('o')
    completedAt = [DateTimeOffset]::UtcNow.ToString('o')
    backupDirectory = $resolvedBackup
    manifestSha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash
    manifestFormatVersion = $manifest.formatVersion
    backupCreatedAt = $backupCreatedAt.ToString('o')
    measuredRpoMinutes = $rpoMinutes
    measuredValidationRtoMinutes = [Math]::Round($stopwatch.Elapsed.TotalMinutes, 2)
    targetRpoMinutes = $TargetRpoMinutes
    targetRtoMinutes = $TargetRtoMinutes
    rpoTargetMet = $rpoMinutes -le $TargetRpoMinutes
    rtoTargetMet = $stopwatch.Elapsed.TotalMinutes -le $TargetRtoMinutes
    status = $status
    liveSecuritySuite = $liveSecuritySuite
    failure = $failure
    note = if ($RunLiveSecuritySuite) { 'RTO includes isolated restore validation and the live security suite.' } else { 'RTO measures isolated restore validation. Use -RunLiveSecuritySuite with running services for the full application check.' }
  }
  $reportPath = Join-Path $reportDirectory ("recovery-drill-{0}.json" -f ([DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')))
  $report | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $reportPath -Encoding utf8
  Write-Output "Recovery drill report: $reportPath"
}
