param(
  [string]$BackupDirectory,
  [int]$TargetRtoMinutes = 30,
  [int]$TargetRpoMinutes = 1440,
  [string]$MaintenanceUser,
  [securestring]$MaintenancePassword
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

try {
  $restoreParameters = @{ BackupDirectory = $resolvedBackup }
  if ($MaintenanceUser) { $restoreParameters.MaintenanceUser = $MaintenanceUser }
  if ($MaintenancePassword) { $restoreParameters.MaintenancePassword = $MaintenancePassword }
  & (Join-Path $PSScriptRoot 'test-restore.ps1') @restoreParameters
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
    backupCreatedAt = $backupCreatedAt.ToString('o')
    measuredRpoMinutes = $rpoMinutes
    measuredValidationRtoMinutes = [Math]::Round($stopwatch.Elapsed.TotalMinutes, 2)
    targetRpoMinutes = $TargetRpoMinutes
    targetRtoMinutes = $TargetRtoMinutes
    rpoTargetMet = $rpoMinutes -le $TargetRpoMinutes
    rtoTargetMet = $stopwatch.Elapsed.TotalMinutes -le $TargetRtoMinutes
    status = $status
    failure = $failure
    note = 'RTO measures isolated restore validation. A full environment recovery drill must additionally start services and run the live security suite.'
  }
  $reportPath = Join-Path $reportDirectory ("recovery-drill-{0}.json" -f ([DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss')))
  $report | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $reportPath -Encoding utf8
  Write-Output "Recovery drill report: $reportPath"
}
