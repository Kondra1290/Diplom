[CmdletBinding()]
param(
  [string]$PfxPassword = '12345678'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$projectRoot = Split-Path -Parent $PSScriptRoot
$backendRoot = Join-Path $projectRoot 'backend'
$testingCertificateRoot = Join-Path $backendRoot 'certs\testing'
$opensslPath = 'C:\Program Files\Git\usr\bin\openssl.exe'
$nodePath = (Get-Command node.exe -ErrorAction Stop).Source
$jestPath = Join-Path $backendRoot 'node_modules\jest\bin\jest.js'
$serverCaPath = Join-Path $backendRoot 'certs\ca-cert.pem'
$expectedUsers = @('admin1', 'approver1', 'petrov', 'testuser1', 'testuser2')

foreach ($requiredPath in @($opensslPath, $nodePath, $jestPath, $serverCaPath)) {
  if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
    throw "Required security-test dependency was not found: $requiredPath"
  }
}

$certificateEvidence = @()
foreach ($username in $expectedUsers) {
  $pfxPath = Join-Path $testingCertificateRoot "$username-testing.pfx"
  if (-not (Test-Path -LiteralPath $pfxPath -PathType Leaf)) {
    throw "Testing PFX was not found for ${username}: $pfxPath"
  }

  $temporaryCertificate = Join-Path $env:TEMP "pam-security-$username-$([Guid]::NewGuid().ToString('N')).pem"
  try {
    $previousPassword = $env:PAM_SECURITY_TEST_PFX_PASSWORD
    try {
      $env:PAM_SECURITY_TEST_PFX_PASSWORD = $PfxPassword
      & $opensslPath pkcs12 -in $pfxPath -clcerts -nokeys `
        -passin env:PAM_SECURITY_TEST_PFX_PASSWORD -out $temporaryCertificate 2>$null
      if ($LASTEXITCODE -ne 0) {
        throw "Testing PFX password or container is invalid for $username"
      }
    } finally {
      if ($null -eq $previousPassword) {
        Remove-Item Env:PAM_SECURITY_TEST_PFX_PASSWORD -ErrorAction SilentlyContinue
      } else {
        $env:PAM_SECURITY_TEST_PFX_PASSWORD = $previousPassword
      }
    }

    $certificateText = (& $opensslPath x509 -in $temporaryCertificate -noout -text 2>&1) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      throw "Unable to inspect testing certificate for $username"
    }
    $expectedSan = "URI:urn:pam:user:$username"
    if ($certificateText.IndexOf($expectedSan, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
      throw "Testing certificate for $username does not contain $expectedSan"
    }
    $certificateEvidence += [ordered]@{
      username = $username
      pfxPath = $pfxPath
      uriSan = "urn:pam:user:$username"
      privateKeyContainerReadable = $true
    }
  } finally {
    Remove-Item -LiteralPath $temporaryCertificate -Force -ErrorAction SilentlyContinue
  }
}

$runId = Get-Date -Format 'yyyyMMddTHHmmssK'
$safeRunId = $runId -replace '[:+]', ''
$reportDirectory = Join-Path $projectRoot "reports\security\preparation-$safeRunId"
New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
$reportPath = Join-Path $reportDirectory 'preparation.json'

$report = [ordered]@{
  preparedAt = (Get-Date).ToString('o')
  projectRoot = $projectRoot
  node = (& $nodePath --version)
  serverCaPath = $serverCaPath
  certificates = $certificateEvidence
  liveTestsExecuted = $false
  commands = [ordered]@{
    unit = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Users\X\Diplom\operations\run-security-test-suite.ps1 -Profile Unit'
    authorization = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Users\X\Diplom\operations\run-security-test-suite.ps1 -Profile Authorization -ConfirmLiveTestEnvironment'
    approvals = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Users\X\Diplom\operations\run-security-test-suite.ps1 -Profile Approvals -ConfirmLiveTestEnvironment'
    csrf = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Users\X\Diplom\operations\run-security-test-suite.ps1 -Profile Csrf -ConfirmLiveTestEnvironment'
    audit = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Users\X\Diplom\operations\run-security-test-suite.ps1 -Profile Audit -ConfirmLiveTestEnvironment'
  }
}
[IO.File]::WriteAllText(
  $reportPath,
  ($report | ConvertTo-Json -Depth 8),
  [Text.UTF8Encoding]::new($false)
)

Write-Output "Security test preparation completed without executing tests."
Write-Output "Preparation evidence: $reportPath"
Write-Output "Instructions: $(Join-Path $projectRoot 'docs\security-testing\README.md')"
