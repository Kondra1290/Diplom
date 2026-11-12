[CmdletBinding()]
param(
  [string]$TargetHost = 'diplom.demo.test',
  [int[]]$TlsPorts = @(3000, 5173),
  [int]$PortScanTimeoutSeconds = 0,
  [ValidateRange(30, 1800)][int]$TlsScanTimeoutSeconds = 300,
  [switch]$FullPortScan,
  [switch]$ConfirmAuthorizedTarget
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not $ConfirmAuthorizedTarget) {
  throw 'Network scanning requires -ConfirmAuthorizedTarget and may be used only against the authorized test host.'
}

$projectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$timestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffZ')
$runId = "network-security-$timestamp"
$reportDirectory = Join-Path $projectRoot "reports\security\$runId"
New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null

function Invoke-NetworkScanProcess {
  param(
    [Parameter(Mandatory=$true)][string]$FilePath,
    [Parameter(Mandatory=$true)][string[]]$Arguments,
    [Parameter(Mandatory=$true)][string]$Name,
    [ValidateRange(10, 7200)][int]$TimeoutSeconds
  )

  $stdoutPath = Join-Path $reportDirectory "$Name.stdout.log"
  $stderrPath = Join-Path $reportDirectory "$Name.stderr.log"
  $argumentText = ($Arguments | ForEach-Object {
    $value = [string]$_
    if ($value -match '[\s"]') { '"' + ($value -replace '"', '\"') + '"' } else { $value }
  }) -join ' '
  $processInfo = [Diagnostics.ProcessStartInfo]::new($FilePath, $argumentText)
  $processInfo.WorkingDirectory = $projectRoot
  $processInfo.UseShellExecute = $false
  $processInfo.CreateNoWindow = $true
  $processInfo.RedirectStandardOutput = $true
  $processInfo.RedirectStandardError = $true
  $process = [Diagnostics.Process]::new()
  $process.StartInfo = $processInfo
  [void]$process.Start()
  $stdoutTask = $process.StandardOutput.ReadToEndAsync()
  $stderrTask = $process.StandardError.ReadToEndAsync()
  $startedAt = Get-Date
  $nextProgressAt = 10
  while (-not $process.HasExited) {
    $elapsed = [int]((Get-Date) - $startedAt).TotalSeconds
    if ($elapsed -ge $TimeoutSeconds) {
      $process.Kill()
      $process.WaitForExit()
      return [pscustomobject]@{ ExitCode = 124; Output = @("$Name exceeded $TimeoutSeconds seconds and was stopped.") }
    }
    if ($elapsed -ge $nextProgressAt) {
      Write-Host "$Name is still running: $elapsed seconds elapsed."
      $nextProgressAt += 10
    }
    Start-Sleep -Seconds 1
    $process.Refresh()
  }
  $process.WaitForExit()
  $stdoutText = $stdoutTask.GetAwaiter().GetResult()
  $stderrText = $stderrTask.GetAwaiter().GetResult()
  [IO.File]::WriteAllText($stdoutPath, $stdoutText, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText($stderrPath, $stderrText, [Text.UTF8Encoding]::new($false))
  $output = @($stdoutText.TrimEnd() -split '\r?\n') + @($stderrText.TrimEnd() -split '\r?\n')
  return [pscustomobject]@{ ExitCode = $process.ExitCode; Output = $output }
}

$nmapPath = 'C:\Program Files (x86)\Nmap\nmap.exe'
if (-not (Test-Path -LiteralPath $nmapPath -PathType Leaf)) {
  throw "Nmap was not found: $nmapPath"
}

$effectivePortTimeout = if ($PortScanTimeoutSeconds -gt 0) { $PortScanTimeoutSeconds } elseif ($FullPortScan) { 1800 } else { 600 }
if ($effectivePortTimeout -lt 30 -or $effectivePortTimeout -gt 7200) {
  throw 'PortScanTimeoutSeconds must be between 30 and 7200 seconds.'
}

$scanModeArguments = if ($FullPortScan) { @('-p-') } else { @('-sV', '--version-light', '--top-ports', '1000') }
$openPortsBase = Join-Path $reportDirectory 'nmap-open-ports'
$openArguments = @('-Pn', '-sT') + $scanModeArguments + @('--open', '-T4', '--max-retries', '1', '--stats-every', '10s', $TargetHost, '-oA', $openPortsBase)
$openResult = Invoke-NetworkScanProcess -FilePath $nmapPath -Arguments $openArguments -Name 'nmap-open-ports' -TimeoutSeconds $effectivePortTimeout
$openResult.Output | Set-Content -LiteralPath (Join-Path $reportDirectory 'nmap-open-ports.log') -Encoding UTF8
$openResult.Output | Write-Output
if ($openResult.ExitCode -ne 0) { throw "Nmap port scan failed with exit code $($openResult.ExitCode)" }

$portList = ($TlsPorts | Sort-Object -Unique) -join ','
$tlsBase = Join-Path $reportDirectory 'nmap-tls'
$tlsArguments = @('-Pn', '-sT', '-p', $portList, '--script', 'ssl-cert,ssl-enum-ciphers,http-security-headers', '-T4', '--max-retries', '1', '--stats-every', '10s', $TargetHost, '-oA', $tlsBase)
$tlsResult = Invoke-NetworkScanProcess -FilePath $nmapPath -Arguments $tlsArguments -Name 'nmap-tls' -TimeoutSeconds $TlsScanTimeoutSeconds
$tlsResult.Output | Set-Content -LiteralPath (Join-Path $reportDirectory 'nmap-tls.log') -Encoding UTF8
$tlsResult.Output | Write-Output
if ($tlsResult.ExitCode -ne 0) { throw "Nmap TLS scan failed with exit code $($tlsResult.ExitCode)" }

Write-Output "Report directory: $reportDirectory"
