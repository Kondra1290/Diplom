param(
  [Parameter(Position = 0)]
  [ValidateSet('Start', 'Restart', 'Stop', 'Status')]
  [string]$Action = 'Status',

  [switch]$SkipFrontend,
  [switch]$Production,
  [switch]$Development,
  [switch]$IncludePostgreSql
)

$ErrorActionPreference = 'Stop'

$operationsRoot = Join-Path $PSScriptRoot 'operations'
$startScript = Join-Path $operationsRoot 'start-stack.ps1'
$stopScript = Join-Path $operationsRoot 'stop-stack.ps1'
$statusScript = Join-Path $operationsRoot 'status-stack.ps1'
$healthScript = Join-Path $operationsRoot 'health-report.ps1'
$useProduction = $Production -or -not $Development

if ($Production -and $Development) {
  throw 'Use either -Production or -Development, not both.'
}

function Start-ProjectStack {
  Write-Output "Starting the project stack in $(if ($useProduction) { 'production' } else { 'development' }) mode."
  & $startScript -SkipFrontend:$SkipFrontend -Production:$useProduction
}

function Stop-ProjectStack {
  & $stopScript -IncludeUntracked -IncludePostgreSql:$IncludePostgreSql
}

switch ($Action) {
  'Start' {
    Start-ProjectStack
    & $healthScript
  }
  'Restart' {
    Stop-ProjectStack
    Start-ProjectStack
    & $healthScript
  }
  'Stop' {
    Stop-ProjectStack
    Write-Output 'Local project processes are stopped. Use the Status action to inspect all dependencies.'
  }
  'Status' {
    & $statusScript
  }
}
