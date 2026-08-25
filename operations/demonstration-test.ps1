[CmdletBinding()]
param(
  [ValidateSet('Quick', 'Full')]
  [string]$Mode = 'Quick',

  [switch]$IncludeBackupCheck,

  [ValidateRange(1, 365)]
  [int]$CertificateWarningDays = 30
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

$backendRoot = Join-Path $script:ProjectRoot 'backend'
$reportDirectory = Join-Path $script:ProjectRoot 'reports\demonstration-tests'
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$reportPath = Join-Path $reportDirectory "demonstration-test-$timestamp.log"

New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null

function Write-ReportLine {
  param([Parameter(Mandatory)][string]$Text)
  $Text | Tee-Object -FilePath $reportPath -Append
}

function Invoke-LoggedNative {
  param(
    [Parameter(Mandatory)][string]$WorkingDirectory,
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string[]]$Arguments,
    [Parameter(Mandatory)][string]$Description
  )

  Write-ReportLine "`n=== $Description ==="
  $commandId = [Guid]::NewGuid().ToString('N')
  $stdoutPath = Join-Path $reportDirectory ".$timestamp-$commandId.stdout.tmp"
  $stderrPath = Join-Path $reportDirectory ".$timestamp-$commandId.stderr.tmp"

  try {
    $process = Start-Process `
      -FilePath $Executable `
      -ArgumentList $Arguments `
      -WorkingDirectory $WorkingDirectory `
      -NoNewWindow `
      -Wait `
      -PassThru `
      -RedirectStandardOutput $stdoutPath `
      -RedirectStandardError $stderrPath

    foreach ($path in @($stdoutPath, $stderrPath)) {
      if (Test-Path -LiteralPath $path -PathType Leaf) {
        Get-Content -LiteralPath $path |
          Tee-Object -FilePath $reportPath -Append
      }
    }

    if ($process.ExitCode -ne 0) {
      throw "$Description failed with exit code $($process.ExitCode)."
    }
  } finally {
    foreach ($path in @($stdoutPath, $stderrPath)) {
      if (Test-Path -LiteralPath $path -PathType Leaf) {
        Remove-Item -LiteralPath $path -Force
      }
    }
  }
}

function Invoke-LoggedPowerShellScript {
  param(
    [Parameter(Mandatory)][string]$Path,
    [string[]]$Arguments = @(),
    [Parameter(Mandatory)][string]$Description
  )

  $nativeArguments = @(
    '-NoProfile',
    '-ExecutionPolicy',
    'Bypass',
    '-File',
    $Path
  ) + @($Arguments)

  Invoke-LoggedNative `
    -WorkingDirectory $script:ProjectRoot `
    -Executable 'powershell.exe' `
    -Arguments $nativeArguments `
    -Description $Description
}

Write-ReportLine 'Lightweight PAM demonstration test'
Write-ReportLine "Started: $([DateTime]::UtcNow.ToString('O'))"
Write-ReportLine "Mode: $Mode"
Write-ReportLine 'Secret values and environment settings are intentionally not printed.'

try {
  if ($Mode -eq 'Full') {
    Write-Warning 'Full mode creates test access/audit records, temporarily changes test certificate/resource state and restores it in finally blocks.'
    Invoke-LoggedPowerShellScript `
      -Path (Join-Path $PSScriptRoot 'release-check.ps1') `
      -Arguments @('-Production', '-IncludeLive', '-CertificateWarningDays', [string]$CertificateWarningDays) `
      -Description 'Full release and live security check'

    Invoke-LoggedNative `
      -WorkingDirectory $backendRoot `
      -Executable 'npm.cmd' `
      -Arguments @('run', 'test:postgres-demo') `
      -Description 'PostgreSQL broker and SQL-console capabilities'

    Invoke-LoggedNative `
      -WorkingDirectory $backendRoot `
      -Executable 'npm.cmd' `
      -Arguments @('run', 'test:approval-jit') `
      -Description 'Approval and PostgreSQL JIT account lifecycle'

    Invoke-LoggedNative `
      -WorkingDirectory $backendRoot `
      -Executable 'npm.cmd' `
      -Arguments @('run', 'test:faults') `
      -Description 'Security and recovery fault tests'
  } else {
    Invoke-LoggedPowerShellScript `
      -Path (Join-Path $PSScriptRoot 'health-report.ps1') `
      -Arguments @('-CertificateWarningDays', [string]$CertificateWarningDays) `
      -Description 'Service, certificate and integration health'

    Invoke-LoggedNative `
      -WorkingDirectory $script:ProjectRoot `
      -Executable 'node.exe' `
      -Arguments @('.\vault\check-security.mjs') `
      -Description 'Vault audit and AppRole security'

    foreach ($test in @(
      @{ Script = 'test:database-integrity'; Description = 'PostgreSQL integrity and audit chain' },
      @{ Script = 'test:catalog'; Description = 'Vault and resource catalog consistency' },
      @{ Script = 'test:sessions'; Description = 'Brokered session isolation' }
    )) {
      Invoke-LoggedNative `
        -WorkingDirectory $backendRoot `
        -Executable 'npm.cmd' `
        -Arguments @('run', $test.Script) `
        -Description $test.Description
    }
  }

  Invoke-LoggedNative `
    -WorkingDirectory $backendRoot `
    -Executable 'npm.cmd' `
    -Arguments @('run', 'test:secret-persistence') `
    -Description 'Plaintext secret persistence check'

  Invoke-LoggedPowerShellScript `
    -Path (Join-Path $PSScriptRoot 'check-production-readiness.ps1') `
    -Description 'Protected file ACL and production configuration check'

  if ($IncludeBackupCheck) {
    Invoke-LoggedPowerShellScript `
      -Path (Join-Path $PSScriptRoot 'backup-stack.ps1') `
      -Arguments @('-DatabaseOnly') `
      -Description 'Signed PostgreSQL backup creation'

    Invoke-LoggedPowerShellScript `
      -Path (Join-Path $PSScriptRoot 'test-restore.ps1') `
      -Arguments @('-SkipDatabaseRestore') `
      -Description 'Latest backup signature and checksum verification'
  }

  Write-ReportLine "`nRESULT: PASSED"
  Write-ReportLine "Finished: $([DateTime]::UtcNow.ToString('O'))"
  Write-Output "Demonstration test passed. Report: $reportPath"
} catch {
  Write-ReportLine "`nRESULT: FAILED"
  Write-ReportLine "Error type: $($_.Exception.GetType().FullName)"
  Write-ReportLine "Error: $($_.Exception.Message)"
  Write-Output "Demonstration test failed. Report: $reportPath"
  throw
}
