[CmdletBinding()]
param(
  [switch]$IncludeLive,
  [switch]$Production,
  [ValidateRange(1, 365)]
  [int]$CertificateWarningDays = 30
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

function Invoke-CheckedCommand {
  param(
    [Parameter(Mandatory)]
    [string]$WorkingDirectory,

    [Parameter(Mandatory)]
    [string]$Executable,

    [Parameter(Mandatory)]
    [string[]]$Arguments,

    [Parameter(Mandatory)]
    [string]$Description
  )

  Write-Output "`n=== $Description ==="
  Push-Location $WorkingDirectory

  try {
    & $Executable @Arguments

    if ($LASTEXITCODE -ne 0) {
      throw "$Description failed with exit code $LASTEXITCODE."
    }
  } finally {
    Pop-Location
  }
}

$backendRoot = Join-Path $script:ProjectRoot 'backend'
$frontendRoot = Join-Path $script:ProjectRoot 'frontend'
$opaRoot = Join-Path $script:ProjectRoot 'opa'

& (Join-Path $PSScriptRoot 'check-prerequisites.ps1') -ForSecurityTests
& (Join-Path $PSScriptRoot 'check-certificate-expiry.ps1') `
  -WarningDays $CertificateWarningDays `
  -FailOnWarning

Invoke-CheckedCommand `
  -WorkingDirectory $backendRoot `
  -Executable 'npm.cmd' `
  -Arguments @('run', 'build') `
  -Description 'Backend production build'

Invoke-CheckedCommand `
  -WorkingDirectory $backendRoot `
  -Executable 'npm.cmd' `
  -Arguments @('test', '--', '--runInBand') `
  -Description 'Backend unit tests'

Invoke-CheckedCommand `
  -WorkingDirectory $backendRoot `
  -Executable 'npm.cmd' `
  -Arguments @('exec', '--', 'eslint', '{src,apps,libs,test}/**/*.ts') `
  -Description 'Backend lint'

Invoke-CheckedCommand `
  -WorkingDirectory $frontendRoot `
  -Executable 'npm.cmd' `
  -Arguments @('run', 'lint') `
  -Description 'Frontend lint'

Invoke-CheckedCommand `
  -WorkingDirectory $frontendRoot `
  -Executable 'npm.cmd' `
  -Arguments @('run', 'build') `
  -Description 'Frontend production build'

Invoke-CheckedCommand `
  -WorkingDirectory $opaRoot `
  -Executable (Join-Path $opaRoot 'opa.exe') `
  -Arguments @('test', '.') `
  -Description 'OPA policy tests'

$powerShellFiles = @(
  Get-Item -LiteralPath (Join-Path $script:ProjectRoot 'project.ps1')
  Get-ChildItem -LiteralPath (Join-Path $script:ProjectRoot 'operations') -Filter '*.ps1' -File
  Get-ChildItem -LiteralPath (Join-Path $script:ProjectRoot 'database') -Filter '*.ps1' -File
  Get-ChildItem -LiteralPath (Join-Path $script:ProjectRoot 'ldap') -Filter '*.ps1' -File
  Get-ChildItem -LiteralPath (Join-Path $script:ProjectRoot 'vault') -Filter '*.ps1' -File
)

foreach ($powerShellFile in $powerShellFiles) {
  $tokens = $null
  $parseErrors = $null
  [void][Management.Automation.Language.Parser]::ParseFile(
    $powerShellFile.FullName,
    [ref]$tokens,
    [ref]$parseErrors
  )

  if ($parseErrors.Count -gt 0) {
    throw "PowerShell syntax check failed: $($powerShellFile.FullName)"
  }
}

Write-Output "`nPowerShell syntax checks passed: $($powerShellFiles.Count) files."

if ($Production) {
  & (Join-Path $PSScriptRoot 'check-production-readiness.ps1')
}

if ($IncludeLive) {
  Write-Warning 'Live checks will create access and audit records and temporarily revoke then restore a test certificate.'
  & (Join-Path $PSScriptRoot 'health-report.ps1') `
    -CertificateWarningDays $CertificateWarningDays

  Invoke-CheckedCommand `
    -WorkingDirectory $script:ProjectRoot `
    -Executable 'node.exe' `
    -Arguments @('.\vault\check-security.mjs') `
    -Description 'Vault audit and AppRole security checks'

  Invoke-CheckedCommand `
    -WorkingDirectory $backendRoot `
    -Executable 'npm.cmd' `
    -Arguments @('run', 'test:database-integrity') `
    -Description 'PostgreSQL integrity checks'

  Invoke-CheckedCommand `
    -WorkingDirectory $backendRoot `
    -Executable 'npm.cmd' `
    -Arguments @('run', 'test:audit-immutability') `
    -Description 'Audit append-only and hash-chain failure test'

  Invoke-CheckedCommand `
    -WorkingDirectory $backendRoot `
    -Executable 'npm.cmd' `
    -Arguments @('run', 'test:catalog') `
    -Description 'PostgreSQL and Vault resource catalog consistency'

  Invoke-CheckedCommand `
    -WorkingDirectory $backendRoot `
    -Executable 'npm.cmd' `
    -Arguments @('run', 'test:e2e', '--', '--runInBand') `
    -Description 'Backend live e2e tests'

  Invoke-CheckedCommand `
    -WorkingDirectory $backendRoot `
    -Executable 'npm.cmd' `
    -Arguments @('run', 'test:security') `
    -Description 'Security smoke tests'

  Invoke-CheckedCommand `
    -WorkingDirectory $backendRoot `
    -Executable 'npm.cmd' `
    -Arguments @('run', 'test:sessions') `
    -Description 'Brokered session security tests'

  Invoke-CheckedCommand `
    -WorkingDirectory $backendRoot `
    -Executable 'npm.cmd' `
    -Arguments @('run', 'test:resource-disable') `
    -Description 'Disabled resource fail-closed test'

  Invoke-CheckedCommand `
    -WorkingDirectory $backendRoot `
    -Executable 'npm.cmd' `
    -Arguments @('run', 'test:credential-references') `
    -Description 'Opaque credential reference security test'

  Invoke-CheckedCommand `
    -WorkingDirectory $backendRoot `
    -Executable 'npm.cmd' `
    -Arguments @('run', 'test:rotation-status') `
    -Description 'Credential rotation readiness test'

  Invoke-CheckedCommand `
    -WorkingDirectory $backendRoot `
    -Executable 'npm.cmd' `
    -Arguments @('run', 'test:database-integrity') `
    -Description 'Post-test PostgreSQL integrity checks'
}

Write-Output "`nRelease check completed successfully."
