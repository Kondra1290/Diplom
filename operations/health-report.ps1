param(
  [ValidateRange(1, 365)]
  [int]$CertificateWarningDays = 30
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot

& (Join-Path $PSScriptRoot 'check-prerequisites.ps1') -ForSecurityTests
& (Join-Path $PSScriptRoot 'status-stack.ps1')
& (Join-Path $PSScriptRoot 'check-certificate-expiry.ps1') `
  -WarningDays $CertificateWarningDays `
  -FailOnWarning

Push-Location (Join-Path $projectRoot 'backend')

try {
  & (Get-Command node.exe).Source '.\test\preflight.mjs'

  if ($LASTEXITCODE -ne 0) {
    throw "Integration preflight failed with exit code $LASTEXITCODE."
  }
} finally {
  Pop-Location
}

Write-Output 'Stack health report completed successfully.'
