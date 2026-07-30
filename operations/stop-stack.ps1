param(
  [switch]$IncludePostgreSql,
  [switch]$IncludeUntracked,
  [switch]$Preview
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

  $previousErrorActionPreference = $ErrorActionPreference

  try {
    $ErrorActionPreference = 'Continue'
    $taskkillOutput = & taskkill.exe /PID $ProcessId /T /F 2>&1
  } finally {
    $ErrorActionPreference = $previousErrorActionPreference
  }

  if ($LASTEXITCODE -ne 0 -and (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue)) {
    throw "Failed to stop tracked process tree $ProcessId`: $taskkillOutput"
  }
}

function Get-ListeningProcessIds {
  param(
    [Parameter(Mandatory)]
    [int]$Port
  )

  $processIds = @()
  $pattern = "^\s*TCP\s+\S+:$Port\s+\S+\s+LISTENING\s+(\d+)\s*$"

  foreach ($line in @(& netstat.exe -ano)) {
    if ($line -match $pattern) {
      $processIds += [int]$matches[1]
    }
  }

  return @($processIds | Select-Object -Unique)
}

function Test-ProjectProcess {
  param(
    [Parameter(Mandatory)]
    [int]$ProcessId,

    [Parameter(Mandatory)]
    [string]$ServiceName
  )

  $processDetails = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue

  if (-not $processDetails) {
    return $false
  }

  $executablePath = [string]$processDetails.Path

  switch ($ServiceName) {
    'backend' {
      return $processDetails.ProcessName -eq 'node'
    }
    'frontend' {
      return $processDetails.ProcessName -eq 'node'
    }
    'opa' {
      return $executablePath -ieq (Join-Path $script:ProjectRoot 'opa\opa.exe')
    }
    'vault' {
      return $executablePath -ieq (Join-Path $script:ProjectRoot 'vault\vault.exe')
    }
    default {
      return $false
    }
  }
}

function Stop-UntrackedProjectService {
  param(
    [Parameter(Mandatory)]
    [string]$ServiceName,

    [Parameter(Mandatory)]
    [int]$Port
  )

  foreach ($processId in @(Get-ListeningProcessIds -Port $Port)) {
    if (-not (Test-ProjectProcess -ProcessId $processId -ServiceName $ServiceName)) {
      throw "Port $Port is occupied by unverified PID $processId. The process was not stopped."
    }

    $process = Get-Process -Id $processId -ErrorAction SilentlyContinue

    if (-not $process) {
      continue
    }

    if ($Preview) {
      Write-Output "Would stop verified project service on port $Port`: $ServiceName (PID $processId)"
      continue
    }

    $previousErrorActionPreference = $ErrorActionPreference

    try {
      $ErrorActionPreference = 'Continue'
      $taskkillOutput = & taskkill.exe /PID $processId /T /F 2>&1
    } finally {
      $ErrorActionPreference = $previousErrorActionPreference
    }

    if ($LASTEXITCODE -ne 0 -and (Get-Process -Id $processId -ErrorAction SilentlyContinue)) {
      throw "Failed to stop verified $ServiceName process $processId`: $taskkillOutput"
    }

    Write-Output "Stopped project service on port $Port`: $ServiceName (PID $processId)"
  }
}

$state = Read-StackState

if ($state) {
  $records = @($state.processes)
  [array]::Reverse($records)

  foreach ($record in $records) {
    if ($Preview) {
      $runningProcess = Get-Process -Id ([int]$record.processId) -ErrorAction SilentlyContinue

      if ($runningProcess -and $runningProcess.ProcessName -eq [string]$record.processName) {
        Write-Output "Would stop tracked service: $($record.service) (PID $($record.processId))"
      }
    } else {
      Stop-TrackedProcessTree `
        -ProcessId ([int]$record.processId) `
        -ExpectedProcessName ([string]$record.processName)
      Write-Output "Stopped tracked service: $($record.service)"
    }
  }
} else {
  Write-Output 'No processes were recorded by start-stack.ps1.'
}

if ($IncludeUntracked) {
  Start-Sleep -Milliseconds 500
  Stop-UntrackedProjectService -ServiceName 'frontend' -Port 5173
  Stop-UntrackedProjectService -ServiceName 'backend' -Port 3000
  Stop-UntrackedProjectService -ServiceName 'vault' -Port 8300
  Stop-UntrackedProjectService -ServiceName 'opa' -Port 8181
}

if ($IncludePostgreSql) {
  $postgresqlService = Get-Service -Name 'postgresql-x64-18' -ErrorAction Stop

  if ($postgresqlService.Status -eq 'Running') {
    if ($Preview) {
      Write-Output 'Would stop PostgreSQL by explicit request.'
    } else {
      Stop-Service -Name 'postgresql-x64-18'
      Write-Output 'Stopped PostgreSQL by explicit request.'
    }
  } else {
    Write-Output 'PostgreSQL is already stopped.'
  }
}

if ($Preview) {
  Write-Output 'Preview completed. No process was stopped and runtime state was not changed.'
  exit 0
}

if (Test-Path -LiteralPath $script:RuntimeDirectory) {
  $resolvedRuntimeDirectory = (Resolve-Path -LiteralPath $script:RuntimeDirectory).Path
  $expectedRuntimeDirectory = Join-Path $script:ProjectRoot 'backend\.temp\stack'

  if ($resolvedRuntimeDirectory -ne $expectedRuntimeDirectory) {
    throw "Unexpected runtime directory: $resolvedRuntimeDirectory"
  }
}

if (Test-Path -LiteralPath $script:StatePath) {
  Remove-Item -LiteralPath $script:StatePath -Force
}

Write-Output 'Requested local stack processes are stopped.'
