[CmdletBinding()]
param(
  [ValidateRange(30, 1800)][int]$TimeoutSeconds = 600,
  [switch]$FailOnVulnerabilities
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$projectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$backendRoot = Join-Path $projectRoot 'backend'
$frontendRoot = Join-Path $projectRoot 'frontend'
$timestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffZ')
$runId = "node-dependency-audit-$timestamp"
$reportDirectory = Join-Path $projectRoot "reports\security\$runId"
New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null

function Invoke-DependencyAuditProcess {
  param(
    [Parameter(Mandatory=$true)][string]$FilePath,
    [Parameter(Mandatory=$true)][string[]]$Arguments,
    [Parameter(Mandatory=$true)][string]$WorkingDirectory,
    [Parameter(Mandatory=$true)][string]$Name,
    [ValidateRange(30, 1800)][int]$ProcessTimeoutSeconds
  )

  $stdoutPath = Join-Path $reportDirectory "$Name.stdout.tmp"
  $stderrPath = Join-Path $reportDirectory "$Name.stderr.tmp"
  $argumentText = ($Arguments | ForEach-Object {
    $value = [string]$_
    if ($value -match '[\s"]') { '"' + ($value -replace '"', '\"') + '"' } else { $value }
  }) -join ' '
  $processInfo = [Diagnostics.ProcessStartInfo]::new()
  $processInfo.FileName = $env:ComSpec
  $processInfo.Arguments = "/d /s /c `"`"$FilePath`" $argumentText`""
  $processInfo.WorkingDirectory = $WorkingDirectory
  $processInfo.UseShellExecute = $false
  $processInfo.CreateNoWindow = $true
  $processInfo.RedirectStandardOutput = $true
  $processInfo.RedirectStandardError = $true
  $process = [Diagnostics.Process]::new()
  $process.StartInfo = $processInfo
  [void]$process.Start()
  $stdoutTask = $process.StandardOutput.ReadToEndAsync()
  $stderrTask = $process.StandardError.ReadToEndAsync()
  if (-not $process.WaitForExit($ProcessTimeoutSeconds * 1000)) {
    $process.Kill()
    $process.WaitForExit()
    return [pscustomobject]@{ ExitCode = 124; Stdout = @(); Stderr = @("$Name exceeded $ProcessTimeoutSeconds seconds and was stopped.") }
  }
  $process.WaitForExit()
  $stdoutText = $stdoutTask.GetAwaiter().GetResult()
  $stderrText = $stderrTask.GetAwaiter().GetResult()
  [IO.File]::WriteAllText($stdoutPath, $stdoutText, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText($stderrPath, $stderrText, [Text.UTF8Encoding]::new($false))
  $stdout = if ([string]::IsNullOrEmpty($stdoutText)) { @() } else { @($stdoutText.TrimEnd() -split '\r?\n') }
  $stderr = if ([string]::IsNullOrEmpty($stderrText)) { @() } else { @($stderrText.TrimEnd() -split '\r?\n') }
  return [pscustomobject]@{ ExitCode = $process.ExitCode; Stdout = $stdout; Stderr = $stderr }
}

$npmPath = (Get-Command npm.cmd -ErrorAction Stop).Source
$targets = @(
  [pscustomobject]@{ Name = 'backend-production'; Directory = $backendRoot; Arguments = @('audit', '--omit=dev', '--json') },
  [pscustomobject]@{ Name = 'backend-full'; Directory = $backendRoot; Arguments = @('audit', '--json') }
)
if (Test-Path -LiteralPath (Join-Path $frontendRoot 'package-lock.json')) {
  $targets += [pscustomobject]@{ Name = 'frontend-production'; Directory = $frontendRoot; Arguments = @('audit', '--omit=dev', '--json') }
}

$results = @()
foreach ($target in $targets) {
  $jsonPath = Join-Path $reportDirectory "$($target.Name).json"
  $errorPath = Join-Path $reportDirectory "$($target.Name).stderr.log"
  $result = Invoke-DependencyAuditProcess -FilePath $npmPath -Arguments @($target.Arguments) -WorkingDirectory $target.Directory -Name $target.Name -ProcessTimeoutSeconds $TimeoutSeconds
  [IO.File]::WriteAllText($jsonPath, (($result.Stdout | ForEach-Object { [string]$_ }) -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText($errorPath, (($result.Stderr | ForEach-Object { [string]$_ }) -join "`n") + "`n", [Text.UTF8Encoding]::new($false))
  $parsed = $null
  $parseError = $null
  try {
    $parsed = Get-Content -LiteralPath $jsonPath -Raw | ConvertFrom-Json
  } catch {
    $parseError = $_.Exception.Message
  }
  $hasError = $parsed -and $parsed.PSObject.Properties.Name -contains 'error'
  $hasMetadata = $parsed -and $parsed.PSObject.Properties.Name -contains 'metadata'
  $hasVulnerabilities = $hasMetadata -and $parsed.metadata -and $parsed.metadata.PSObject.Properties.Name -contains 'vulnerabilities'
  $executionError = if ($hasError) { [string]$parsed.error.code } elseif ($parseError) { $parseError } else { $null }
  $vulnerabilities = if ($hasVulnerabilities) { $parsed.metadata.vulnerabilities } else { $null }
  $results += [pscustomobject]@{
    Target = $target.Name
    ExitCode = $result.ExitCode
    Completed = $null -eq $executionError -and $null -ne $vulnerabilities
    Info = if ($vulnerabilities) { [int]$vulnerabilities.info } else { 0 }
    Low = if ($vulnerabilities) { [int]$vulnerabilities.low } else { 0 }
    Moderate = if ($vulnerabilities) { [int]$vulnerabilities.moderate } else { 0 }
    High = if ($vulnerabilities) { [int]$vulnerabilities.high } else { 0 }
    Critical = if ($vulnerabilities) { [int]$vulnerabilities.critical } else { 0 }
    ExecutionError = $executionError
    Report = $jsonPath
  }
}

$summaryPath = Join-Path $reportDirectory 'dependency-audit-summary.json'
[IO.File]::WriteAllText($summaryPath, (ConvertTo-Json $results -Depth 6) + "`n", [Text.UTF8Encoding]::new($false))
$results | Format-Table Target,Completed,Info,Low,Moderate,High,Critical,ExitCode -AutoSize
Write-Output "Report directory: $reportDirectory"
Write-Output "Summary: $summaryPath"

$executionFailures = @($results | Where-Object { -not $_.Completed })
if ($executionFailures.Count -gt 0) {
  throw "npm audit could not produce a valid report for: $(($executionFailures.Target) -join ', ')."
}

$findings = @($results | Where-Object { ($_.Low + $_.Moderate + $_.High + $_.Critical) -gt 0 })
if ($findings.Count -gt 0) {
  $message = "npm audit completed and found vulnerabilities in: $(($findings.Target) -join ', '). Review dependency-audit-summary.json."
  if ($FailOnVulnerabilities) {
    throw $message
  }
  Write-Warning $message
}
