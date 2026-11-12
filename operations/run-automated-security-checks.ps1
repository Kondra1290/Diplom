[CmdletBinding()]
param(
  [ValidateSet('Safe', 'Live', 'Network', 'All')]
  [string]$Profile = 'Safe',

  [switch]$ConfirmLiveTestEnvironment,
  [switch]$ConfirmNetworkScan,
  [switch]$FullPortScan,

  [string]$TargetHost = 'diplom.demo.test',
  [int[]]$TlsPorts = @(3000, 5173),
  [string]$AccessResource = 'grafana',
  [string]$ApprovalResource = 'grafana'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$projectRoot = Split-Path -Parent $PSScriptRoot
$backendRoot = Join-Path $projectRoot 'backend'
$frontendRoot = Join-Path $projectRoot 'frontend'
$nodePath = (Get-Command node.exe -ErrorAction Stop).Source
$npmPath = 'C:\Program Files\nodejs\npm.cmd'
$nmapPath = 'C:\Program Files (x86)\Nmap\nmap.exe'
$runId = "automated-$((Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))"
$reportDirectory = Join-Path $projectRoot "reports\security\$runId"
$dependencyReportDirectory = Join-Path $reportDirectory 'dependencies'
$networkReportDirectory = Join-Path $reportDirectory 'network'
$steps = [Collections.Generic.List[object]]::new()

New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
New-Item -ItemType Directory -Path $dependencyReportDirectory -Force | Out-Null
New-Item -ItemType Directory -Path $networkReportDirectory -Force | Out-Null

function ConvertTo-SafeName {
  param([Parameter(Mandatory=$true)][string]$Value)
  return ($Value -replace '[^A-Za-z0-9._-]', '-')
}

function Write-Utf8 {
  param(
    [Parameter(Mandatory=$true)][string]$Path,
    [Parameter(Mandatory=$true)][string]$Value
  )
  [IO.File]::WriteAllText($Path, $Value, [Text.UTF8Encoding]::new($false))
}

function Invoke-AutomatedStep {
  param(
    [Parameter(Mandatory=$true)][string]$Name,
    [Parameter(Mandatory=$true)][scriptblock]$Action,
    [switch]$ContinueOnFailure
  )

  $startedAt = Get-Date
  $logPath = Join-Path $reportDirectory "$(ConvertTo-SafeName $Name).log"
  Write-Output "`n=== $Name ==="
  try {
    $output = & $Action 2>&1
    $exitCode = $LASTEXITCODE
    $outputText = ($output | ForEach-Object { [string]$_ }) -join "`r`n"
    Write-Utf8 -Path $logPath -Value "$outputText`r`n"
    if ($outputText) { Write-Output $outputText }
    if ($null -ne $exitCode -and $exitCode -ne 0) {
      throw "Step returned exit code $exitCode"
    }
    $steps.Add([ordered]@{
      name = $Name
      passed = $true
      startedAt = $startedAt.ToString('o')
      finishedAt = (Get-Date).ToString('o')
      log = Split-Path -Leaf $logPath
    })
  } catch {
    $message = $_.Exception.Message
    if (-not (Test-Path -LiteralPath $logPath)) {
      Write-Utf8 -Path $logPath -Value "$message`r`n"
    }
    $steps.Add([ordered]@{
      name = $Name
      passed = $false
      startedAt = $startedAt.ToString('o')
      finishedAt = (Get-Date).ToString('o')
      log = Split-Path -Leaf $logPath
      error = $message
    })
    Write-Warning "$Name failed: $message"
    if (-not $ContinueOnFailure) { throw }
  }
}

function Invoke-NpmAudit {
  param(
    [Parameter(Mandatory=$true)][string]$WorkingDirectory,
    [Parameter(Mandatory=$true)][string]$ReportName,
    [switch]$ProductionOnly
  )

  if (-not (Test-Path -LiteralPath (Join-Path $WorkingDirectory 'package-lock.json'))) {
    throw "package-lock.json was not found in $WorkingDirectory"
  }
  if (-not (Test-Path -LiteralPath $npmPath -PathType Leaf)) {
    throw "npm.cmd was not found: $npmPath"
  }

  $arguments = @('audit')
  if ($ProductionOnly) { $arguments += '--omit=dev' }
  $arguments += '--json'
  Push-Location $WorkingDirectory
  try {
    $auditPath = Join-Path $dependencyReportDirectory $ReportName
    $auditErrorPath = Join-Path $dependencyReportDirectory "$ReportName.stderr.log"
    $auditOutput = & $npmPath @arguments 2> $auditErrorPath
    $auditExitCode = $LASTEXITCODE
    $auditText = ($auditOutput | ForEach-Object { [string]$_ }) -join "`n"
    Write-Utf8 -Path $auditPath -Value "$auditText`n"
    Write-Output "Audit report: $auditPath"
    if ($auditExitCode -ne 0) {
      throw "npm audit reported vulnerabilities or an execution error (exit code $auditExitCode)"
    }
  } finally {
    Pop-Location
  }
}

function Invoke-SafeChecks {
  Invoke-AutomatedStep -Name 'preparation' -ContinueOnFailure -Action {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'prepare-security-test-suite.ps1')
  }
  Invoke-AutomatedStep -Name 'unit-security-tests' -ContinueOnFailure -Action {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'run-security-test-suite.ps1') -Profile Unit
  }
  Invoke-AutomatedStep -Name 'backend-production-npm-audit' -ContinueOnFailure -Action {
    Invoke-NpmAudit -WorkingDirectory $backendRoot -ReportName 'backend-production-audit.json' -ProductionOnly
  }
  Invoke-AutomatedStep -Name 'backend-full-npm-audit' -ContinueOnFailure -Action {
    Invoke-NpmAudit -WorkingDirectory $backendRoot -ReportName 'backend-full-audit.json'
  }
  if (Test-Path -LiteralPath (Join-Path $frontendRoot 'package-lock.json')) {
    Invoke-AutomatedStep -Name 'frontend-production-npm-audit' -ContinueOnFailure -Action {
      Invoke-NpmAudit -WorkingDirectory $frontendRoot -ReportName 'frontend-production-audit.json' -ProductionOnly
    }
  }
}

function Invoke-LiveChecks {
  if (-not $ConfirmLiveTestEnvironment) {
    throw 'Live checks require -ConfirmLiveTestEnvironment because they create temporary approvals and sessions.'
  }
  Invoke-AutomatedStep -Name 'live-security-profiles' -ContinueOnFailure -Action {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'run-security-test-suite.ps1') -Profile AllLive -ConfirmLiveTestEnvironment
  }
  Invoke-AutomatedStep -Name 'tls-security-headers' -ContinueOnFailure -Action {
    Push-Location $backendRoot
    try {
      & $nodePath '.\test\security\tls-security-headers.mjs'
    } finally {
      Pop-Location
    }
  }
  Invoke-AutomatedStep -Name 'live-security-summary' -ContinueOnFailure -Action {
    Push-Location $backendRoot
    try {
      & $nodePath '.\test\security\summarize-results.mjs' $runId
    } finally {
      Pop-Location
    }
  }
}

function Invoke-NetworkChecks {
  if (-not $ConfirmNetworkScan) {
    throw 'Network checks require -ConfirmNetworkScan and must target only the authorized test host.'
  }
  if (-not (Test-Path -LiteralPath $nmapPath -PathType Leaf)) {
    throw "Nmap was not found: $nmapPath"
  }
  $portArguments = if ($FullPortScan) { @('-p-') } else { @('--top-ports', '1000') }
  Invoke-AutomatedStep -Name 'nmap-open-ports' -ContinueOnFailure -Action {
    & $nmapPath -Pn -sT -sV --version-light @portArguments --open -T3 $TargetHost -oA (Join-Path $networkReportDirectory 'nmap-open-ports')
  }
  $portList = ($TlsPorts | Sort-Object -Unique) -join ','
  Invoke-AutomatedStep -Name 'nmap-tls' -ContinueOnFailure -Action {
    & $nmapPath -Pn -sT -p $portList --script ssl-cert,ssl-enum-ciphers,http-security-headers $TargetHost -oA (Join-Path $networkReportDirectory 'nmap-tls')
  }
}

$previousEnvironment = [ordered]@{
  SECURITY_TEST_RUN_ID = $env:SECURITY_TEST_RUN_ID
  SECURITY_TEST_REPORT_DIRECTORY = $env:SECURITY_TEST_REPORT_DIRECTORY
  SECURITY_TEST_ACCESS_RESOURCE = $env:SECURITY_TEST_ACCESS_RESOURCE
  SECURITY_TEST_APPROVAL_RESOURCE = $env:SECURITY_TEST_APPROVAL_RESOURCE
}

try {
  $env:SECURITY_TEST_RUN_ID = $runId
  $env:SECURITY_TEST_REPORT_DIRECTORY = $reportDirectory
  $env:SECURITY_TEST_ACCESS_RESOURCE = $AccessResource
  $env:SECURITY_TEST_APPROVAL_RESOURCE = $ApprovalResource

  if ($Profile -in @('Safe', 'All')) { Invoke-SafeChecks }
  if ($Profile -in @('Live', 'All')) { Invoke-LiveChecks }
  if ($Profile -in @('Network', 'All')) { Invoke-NetworkChecks }
} finally {
  foreach ($entry in $previousEnvironment.GetEnumerator()) {
    if ($null -eq $entry.Value) {
      Remove-Item "Env:$($entry.Key)" -ErrorAction SilentlyContinue
    } else {
      Set-Item "Env:$($entry.Key)" $entry.Value
    }
  }
}

$manifest = [ordered]@{
  runId = $runId
  profile = $Profile
  targetHost = $TargetHost
  generatedAt = (Get-Date).ToString('o')
  passed = $steps.Count -gt 0 -and @($steps | Where-Object { -not $_.passed }).Count -eq 0
  steps = $steps
  manualChecksStillRequired = @(
    'Physical hardware token insertion, PIN entry, and token removal',
    'TPM-backed private-key and workstation checks',
    'Manual confirmation of ZAP XSS findings',
    'Dependency fault injection and recovery observation',
    'Security interpretation of unexpected network ports'
  )
}
$manifestPath = Join-Path $reportDirectory 'automated-manifest.json'
Write-Utf8 -Path $manifestPath -Value "$(ConvertTo-Json $manifest -Depth 8)`n"

$rows = $steps | ForEach-Object {
  $errorText = if ($_.Contains('error')) { [string]$_.error } else { '—' }
  "| $($_.name) | $(if ($_.passed) { 'Пройден' } else { 'Не пройден' }) | $($_.log) | $($errorText -replace '\|', '\|') |"
}
$markdown = @"
# Автоматизированные проверки безопасности

Идентификатор запуска: ``$runId``.

Профиль: ``$Profile``.

Общий результат: **$(if ($manifest.passed) { 'пройдено' } else { 'не пройдено' })**.

| Этап | Результат | Журнал | Ошибка |
|---|---:|---|---|
$($rows -join "`n")

## Проверки, оставшиеся ручными

$($manifest.manualChecksStillRequired | ForEach-Object { "- $_" } | Out-String)
"@
$markdownPath = Join-Path $reportDirectory 'automated-summary.md'
Write-Utf8 -Path $markdownPath -Value $markdown

Write-Output "`nAutomated security evidence: $reportDirectory"
Write-Output "Manifest: $manifestPath"
Write-Output "Summary: $markdownPath"
if (-not $manifest.passed) { exit 1 }
