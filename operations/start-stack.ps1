param(
  [switch]$SkipFrontend
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

New-Item -ItemType Directory -Path $script:RuntimeDirectory -Force | Out-Null
New-Item -ItemType Directory -Path $script:LogDirectory -Force | Out-Null
Repair-DuplicatePathEnvironmentVariable

$existingState = Read-StackState
$trackedProcesses = @()
$postgreSqlStartedByScript = $false

if ($existingState) {
  $postgreSqlStartedByScript = [bool]$existingState.postgreSqlStartedByScript

  foreach ($record in @($existingState.processes)) {
    $runningProcess = Get-Process -Id ([int]$record.processId) -ErrorAction SilentlyContinue

    if ($runningProcess -and $runningProcess.ProcessName -eq $record.processName) {
      $trackedProcesses += $record
    }
  }
}

function Start-TrackedProcess {
  param(
    [Parameter(Mandatory)]
    [string]$ServiceName,

    [Parameter(Mandatory)]
    [string]$FilePath,

    [Parameter(Mandatory)]
    [string[]]$ArgumentList,

    [Parameter(Mandatory)]
    [string]$WorkingDirectory,

    [Parameter(Mandatory)]
    [string]$ExpectedProcessName
  )

  $standardOutputPath = Join-Path $script:LogDirectory "$ServiceName.out.log"
  $standardErrorPath = Join-Path $script:LogDirectory "$ServiceName.err.log"
  $process = Start-Process `
    -FilePath $FilePath `
    -ArgumentList $ArgumentList `
    -WorkingDirectory $WorkingDirectory `
    -WindowStyle Hidden `
    -RedirectStandardOutput $standardOutputPath `
    -RedirectStandardError $standardErrorPath `
    -PassThru

  $script:trackedProcesses += [pscustomobject]@{
    service = $ServiceName
    processId = $process.Id
    processName = $ExpectedProcessName
    startedAt = [DateTime]::UtcNow.ToString('o')
  }
}

$postgresqlService = Get-Service -Name 'postgresql-x64-18' -ErrorAction Stop

if ($postgresqlService.Status -ne 'Running') {
  Start-Service -Name $postgresqlService.Name
  $postgreSqlStartedByScript = $true
}

Wait-TcpPort -HostName '127.0.0.1' -Port 5432 -ServiceName 'PostgreSQL'

if (-not (Test-TcpPort -HostName '192.168.56.11' -Port 636)) {
  throw 'OpenLDAP LDAPS is unavailable. In Ubuntu run: sudo systemctl start slapd && sudo ss -lntp | grep '':636'''
}

if (-not (Test-TcpPort -HostName '127.0.0.1' -Port 8181)) {
  Start-TrackedProcess `
    -ServiceName 'opa' `
    -FilePath (Join-Path $script:ProjectRoot 'opa\opa.exe') `
    -ArgumentList @(
      'run',
      '--server',
      '--watch',
      (Join-Path $script:ProjectRoot 'opa\access.rego')
    ) `
    -WorkingDirectory $script:ProjectRoot `
    -ExpectedProcessName 'opa'
  Wait-TcpPort -HostName '127.0.0.1' -Port 8181 -ServiceName 'OPA'
}

if (-not (Test-TcpPort -HostName '127.0.0.1' -Port 8300)) {
  Start-TrackedProcess `
    -ServiceName 'vault' `
    -FilePath (Join-Path $script:ProjectRoot 'vault\vault.exe') `
    -ArgumentList @(
      'server',
      "-config=$(Join-Path $script:ProjectRoot 'vault\server.hcl')"
    ) `
    -WorkingDirectory $script:ProjectRoot `
    -ExpectedProcessName 'vault'
  Wait-TcpPort -HostName '127.0.0.1' -Port 8300 -ServiceName 'Vault'
}

& (Get-Command node.exe).Source (Join-Path $script:ProjectRoot 'vault\unseal.mjs')

if ($LASTEXITCODE -ne 0) {
  throw "Vault unseal failed with exit code $LASTEXITCODE."
}

$commandProcessor = $env:ComSpec

if (-not (Test-TcpPort -HostName 'localhost' -Port 3000)) {
  Start-TrackedProcess `
    -ServiceName 'backend' `
    -FilePath $commandProcessor `
    -ArgumentList @(
      '/d',
      '/s',
      '/c',
      'npm.cmd run start:dev'
    ) `
    -WorkingDirectory (Join-Path $script:ProjectRoot 'backend') `
    -ExpectedProcessName 'cmd'
  Wait-TcpPort -HostName 'localhost' -Port 3000 -ServiceName 'Backend' -TimeoutSeconds 45
}

if (-not $SkipFrontend -and -not (Test-TcpPort -HostName 'localhost' -Port 5173)) {
  Start-TrackedProcess `
    -ServiceName 'frontend' `
    -FilePath $commandProcessor `
    -ArgumentList @(
      '/d',
      '/s',
      '/c',
      'npm.cmd run dev'
    ) `
    -WorkingDirectory (Join-Path $script:ProjectRoot 'frontend') `
    -ExpectedProcessName 'cmd'
  Wait-TcpPort -HostName 'localhost' -Port 5173 -ServiceName 'Frontend' -TimeoutSeconds 45
}

Write-StackState `
  -Processes $trackedProcesses `
  -PostgreSqlStartedByScript $postgreSqlStartedByScript

Get-StackServiceStatus | Format-Table -AutoSize
Write-Output "Stack startup completed. Runtime state: $script:StatePath"
