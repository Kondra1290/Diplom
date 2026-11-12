[CmdletBinding()]
param([switch]$ConfirmIsolatedTestEnvironment)

$ErrorActionPreference = 'Stop'

if (-not $ConfirmIsolatedTestEnvironment) {
  throw 'This test connects to the running backend with the petrov testing certificate. Repeat with -ConfirmIsolatedTestEnvironment only on the isolated test stand.'
}

Set-StrictMode -Version Latest
$projectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$backendRoot = Join-Path $projectRoot 'backend'
$timestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffZ')
$runId = "tls-security-headers-$timestamp"
$reportDirectory = Join-Path $projectRoot "reports\security\$runId"
New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
$env:SECURITY_TEST_RUN_ID = $runId
$env:SECURITY_TEST_REPORT_DIRECTORY = $reportDirectory

$nodePath = (Get-Command node.exe -ErrorAction Stop).Source
$stdoutPath = Join-Path $reportDirectory 'tls-security-headers.stdout.log'
$stderrPath = Join-Path $reportDirectory 'tls-security-headers.stderr.log'
$logPath = Join-Path $reportDirectory 'tls-security-headers.log'
$processInfo = [Diagnostics.ProcessStartInfo]::new($nodePath, '.\test\security\tls-security-headers.mjs')
$processInfo.WorkingDirectory = $backendRoot
$processInfo.UseShellExecute = $false
$processInfo.CreateNoWindow = $true
$processInfo.RedirectStandardOutput = $true
$processInfo.RedirectStandardError = $true
$process = [Diagnostics.Process]::new()
$process.StartInfo = $processInfo
[void]$process.Start()
$stdoutTask = $process.StandardOutput.ReadToEndAsync()
$stderrTask = $process.StandardError.ReadToEndAsync()
if (-not $process.WaitForExit(300000)) {
  $process.Kill()
  $process.WaitForExit()
  throw "TLS and security-header test exceeded 300 seconds and was stopped. See $reportDirectory"
}
$process.WaitForExit()
$exitCode = $process.ExitCode
$stdoutText = $stdoutTask.GetAwaiter().GetResult()
$stderrText = $stderrTask.GetAwaiter().GetResult()
[IO.File]::WriteAllText($stdoutPath, $stdoutText, [Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText($stderrPath, $stderrText, [Text.UTF8Encoding]::new($false))
$output = @($stdoutText.TrimEnd() -split '\r?\n') + @($stderrText.TrimEnd() -split '\r?\n')
$output | Set-Content -LiteralPath $logPath -Encoding UTF8
$output | Write-Output
if ($exitCode -ne 0) {
  throw "TLS and security-header test failed with exit code $exitCode. See $logPath"
}
Write-Output "Report directory: $reportDirectory"
