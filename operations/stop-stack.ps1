param(
  [switch]$IncludePostgreSql
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

function Stop-TrackedProcessTree {
  param(
    [Parameter(Mandatory)]
    [int]$ProcessId,

    [Parameter(Mandatory)]
    [string]$ExpectedProcessName
  )

  $process = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue

  if (-not $process) {
    return
  }

  if ($process.ProcessName -ne $ExpectedProcessName) {
    Write-Warning "PID $ProcessId now belongs to $($process.ProcessName); it was not stopped."
    return
  }

  $taskkillOutput = & taskkill.exe /PID $ProcessId /T /F 2>&1

  if ($LASTEXITCODE -ne 0 -and (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue)) {
    throw "Failed to stop tracked process tree $ProcessId`: $taskkillOutput"
  }
}

$state = Read-StackState

if (-not $state) {
  Write-Output 'No processes were recorded by start-stack.ps1. Existing manual processes were not stopped.'
  exit 0
}

$records = @($state.processes)
[array]::Reverse($records)

foreach ($record in $records) {
  Stop-TrackedProcessTree `
    -ProcessId ([int]$record.processId) `
    -ExpectedProcessName ([string]$record.processName)
  Write-Output "Stopped tracked service: $($record.service)"
}

if ($IncludePostgreSql) {
  if ([bool]$state.postgreSqlStartedByScript) {
    Stop-Service -Name 'postgresql-x64-18'
    Write-Output 'Stopped PostgreSQL because it was started by start-stack.ps1.'
  } else {
    Write-Output 'PostgreSQL was already running before start-stack.ps1 and was not stopped.'
  }
}

$resolvedRuntimeDirectory = (Resolve-Path -LiteralPath $script:RuntimeDirectory).Path
$expectedRuntimeDirectory = Join-Path $script:ProjectRoot 'backend\.temp\stack'

if ($resolvedRuntimeDirectory -ne $expectedRuntimeDirectory) {
  throw "Unexpected runtime directory: $resolvedRuntimeDirectory"
}

if (Test-Path -LiteralPath $script:StatePath) {
  Remove-Item -LiteralPath $script:StatePath -Force
}

Write-Output 'Tracked local stack processes are stopped.'
