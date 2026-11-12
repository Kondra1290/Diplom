[CmdletBinding()]
param(
  [ValidateSet('Unit', 'Authorization', 'Approvals', 'Csrf', 'Audit', 'AllLive')]
  [string]$Profile = 'Unit',

  [switch]$ConfirmLiveTestEnvironment
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$projectRoot = Split-Path -Parent $PSScriptRoot
$backendRoot = Join-Path $projectRoot 'backend'
$nodePath = (Get-Command node.exe -ErrorAction Stop).Source
$jestPath = Join-Path $backendRoot 'node_modules\jest\bin\jest.js'
if ([string]::IsNullOrWhiteSpace($env:SECURITY_TEST_RUN_ID)) {
  $env:SECURITY_TEST_RUN_ID = (Get-Date -Format 'yyyyMMddTHHmmssZ')
}

function Invoke-NodeFile {
  param([Parameter(Mandatory=$true)][string]$Path, [string[]]$Arguments = @())
  Push-Location $backendRoot
  try {
    & $nodePath $Path @Arguments
    if ($LASTEXITCODE -ne 0) {
      throw "Command failed with exit code ${LASTEXITCODE}: node $Path $($Arguments -join ' ')"
    }
  } finally {
    Pop-Location
  }
}

function Assert-LiveConfirmation {
  if (-not $ConfirmLiveTestEnvironment) {
    throw 'Live security tests can create approvals and short-lived resource sessions. Repeat with -ConfirmLiveTestEnvironment only in the isolated test environment.'
  }
}

function Invoke-UnitProfile {
  $tests = @(
    'security/csrf-protection.spec.ts',
    'security/security-headers.middleware.spec.ts',
    'auth/client-certificate.guard.spec.ts',
    'auth/testing-certificate-registry.service.spec.ts',
    'auth/user-certificate-selection.service.spec.ts',
    'access/access-approval-security.spec.ts',
    'admin/certificate-administration.service.spec.ts',
    'admin/hardware-token-action-request.service.spec.ts',
    'resources/resource.service.spec.ts',
    'audit/audit-checkpoint.service.spec.ts'
    'audit/authorization-denial-audit.filter.spec.ts'
  )
  Invoke-NodeFile -Path $jestPath -Arguments (@('--runInBand') + $tests)
}

function Invoke-LiveProfile([string]$Name) {
  Assert-LiveConfirmation
  $scripts = @{
    Authorization = 'test/security/authorization-idor.mjs'
    Approvals = 'test/security/approval-concurrency.mjs'
    Csrf = 'test/security/csrf-browser-requests.mjs'
    Audit = 'test/live-audit-immutability.mjs'
  }
  Invoke-NodeFile -Path $scripts[$Name]
}

switch ($Profile) {
  'Unit' { Invoke-UnitProfile }
  'Authorization' { Invoke-LiveProfile 'Authorization' }
  'Approvals' { Invoke-LiveProfile 'Approvals' }
  'Csrf' { Invoke-LiveProfile 'Csrf' }
  'Audit' { Invoke-LiveProfile 'Audit' }
  'AllLive' {
    Assert-LiveConfirmation
    $failedProfiles = @()
    foreach ($name in @('Authorization', 'Approvals', 'Csrf', 'Audit')) {
      try {
        Invoke-LiveProfile $name
      } catch {
        $failedProfiles += $name
        Write-Warning "Live profile $name failed: $($_.Exception.Message)"
      }
    }
    if ($failedProfiles.Count -gt 0) {
      throw "Live security profiles failed: $($failedProfiles -join ', '). Other profiles were still executed; inspect reports\security\$($env:SECURITY_TEST_RUN_ID)."
    }
  }
}
