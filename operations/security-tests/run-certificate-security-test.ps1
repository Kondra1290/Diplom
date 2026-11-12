[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$projectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$backendRoot = Join-Path $projectRoot 'backend'
$timestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssfffZ')
$runId = "certificate-security-$timestamp"
$reportDirectory = Join-Path $projectRoot "reports\security\$runId"
New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
$env:SECURITY_TEST_RUN_ID = $runId
$env:SECURITY_TEST_REPORT_DIRECTORY = $reportDirectory
$tests = @(
  'src/auth/client-certificate.guard.spec.ts',
  'src/auth/testing-certificate-registry.service.spec.ts',
  'src/auth/user-certificate-selection.service.spec.ts',
  'src/auth/certificate-bound-session-owner.spec.ts',
  'src/admin/certificate-administration.service.spec.ts',
  'src/admin/certificate-administration.controller.spec.ts',
  'src/admin/client-certificate-action-request.service.spec.ts',
  'src/admin/software-certificate-enrollment.service.spec.ts',
  'src/admin/software-certificate-enrollment.controller.spec.ts'
)
$nodePath = (Get-Command node.exe -ErrorAction Stop).Source
$jestPath = Join-Path $backendRoot 'node_modules\jest\bin\jest.js'
if (-not (Test-Path -LiteralPath $jestPath -PathType Leaf)) { throw "Jest was not found: $jestPath" }
$resultPath = Join-Path $reportDirectory 'certificate-security.json'
$stdoutPath = Join-Path $reportDirectory 'certificate-security.stdout.log'
$stderrPath = Join-Path $reportDirectory 'certificate-security.stderr.log'
$logPath = Join-Path $reportDirectory 'certificate-security.log'
$arguments = @($jestPath, '--runInBand', '--json', "--outputFile=$resultPath") + $tests
$argumentText = ($arguments | ForEach-Object {
  $value = [string]$_
  if ($value -match '[\s"]') { '"' + ($value -replace '"', '\"') + '"' } else { $value }
}) -join ' '
$processInfo = [Diagnostics.ProcessStartInfo]::new($nodePath, $argumentText)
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
if (-not $process.WaitForExit(900000)) { $process.Kill(); $process.WaitForExit(); throw "Certificate security test exceeded 900 seconds. See $reportDirectory" }
$process.WaitForExit()
$exitCode = $process.ExitCode
$stdoutText = $stdoutTask.GetAwaiter().GetResult()
$stderrText = $stderrTask.GetAwaiter().GetResult()
[IO.File]::WriteAllText($stdoutPath, $stdoutText, [Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText($stderrPath, $stderrText, [Text.UTF8Encoding]::new($false))
$output = @($stdoutText.TrimEnd() -split '\r?\n') + @($stderrText.TrimEnd() -split '\r?\n')
$output | Set-Content -LiteralPath $logPath -Encoding UTF8
$output | Write-Output
if ($exitCode -ne 0) { throw "Certificate security test failed with exit code $exitCode. See $logPath" }
Write-Output "Jest report: $resultPath"
Write-Output "Report directory: $reportDirectory"
