param(
  [Parameter(Position = 0)]
  [ValidateSet('Start', 'Restart', 'Stop', 'Status')]
  [string]$Action = 'Status',

  [switch]$SkipFrontend,
  [switch]$IncludePostgreSql
)

$ErrorActionPreference = 'Stop'

$operationsRoot = Join-Path $PSScriptRoot 'operations'
$startScript = Join-Path $operationsRoot 'start-stack.ps1'
$stopScript = Join-Path $operationsRoot 'stop-stack.ps1'
$statusScript = Join-Path $operationsRoot 'status-stack.ps1'
$healthScript = Join-Path $operationsRoot 'health-report.ps1'
$ensureTestAdminCertificateScript = Join-Path $operationsRoot 'ensure-test-admin-software-certificate.ps1'

function Start-ProjectStack {
  $previousTestRebindSetting = $env:HARDWARE_TOKEN_REBIND_TEST_ENABLED
  $previousLocalDevelopmentSetting = $env:PAM_LOCAL_DEVELOPMENT_MODE
  $previousTestAdminCertificateSerials = $env:TEST_ADMIN_DEMO_CERTIFICATE_SERIALS

  try {
    $env:PAM_LOCAL_DEVELOPMENT_MODE = 'true'
    $env:HARDWARE_TOKEN_REBIND_TEST_ENABLED = 'true'
    $testAdminCertificateSerial = @(
      & $ensureTestAdminCertificateScript
    ) | Select-Object -Last 1
    if ($testAdminCertificateSerial -notmatch '^[0-9A-F]+$') {
      throw 'Failed to prepare the administrator demonstration certificate.'
    }
    $env:TEST_ADMIN_DEMO_CERTIFICATE_SERIALS = $testAdminCertificateSerial

    Write-Output 'Starting the unified local demonstration mode with test token rebinding enabled.'
    & $startScript -SkipFrontend:$SkipFrontend
  } finally {
    if ($null -eq $previousTestRebindSetting) {
      Remove-Item Env:HARDWARE_TOKEN_REBIND_TEST_ENABLED -ErrorAction SilentlyContinue
    } else {
      $env:HARDWARE_TOKEN_REBIND_TEST_ENABLED = $previousTestRebindSetting
    }

    if ($null -eq $previousLocalDevelopmentSetting) {
      Remove-Item Env:PAM_LOCAL_DEVELOPMENT_MODE -ErrorAction SilentlyContinue
    } else {
      $env:PAM_LOCAL_DEVELOPMENT_MODE = $previousLocalDevelopmentSetting
    }

    if ($null -eq $previousTestAdminCertificateSerials) {
      Remove-Item Env:TEST_ADMIN_DEMO_CERTIFICATE_SERIALS -ErrorAction SilentlyContinue
    } else {
      $env:TEST_ADMIN_DEMO_CERTIFICATE_SERIALS = $previousTestAdminCertificateSerials
    }
  }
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
