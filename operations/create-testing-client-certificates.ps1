[CmdletBinding()]
param(
  [ValidateNotNullOrEmpty()]
  [string[]]$Username = @('admin1', 'approver1', 'petrov'),

  [ValidateRange(30, 825)]
  [int]$ValidityDays = 365,

  [ValidateNotNullOrEmpty()]
  [string]$PfxPassword = '12345678',

  [switch]$Renew
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$certificateRoot = Join-Path $projectRoot 'backend\certs'
$testingDirectory = Join-Path $certificateRoot 'testing'
$opensslPath = 'C:\Program Files\Git\usr\bin\openssl.exe'
$productionCaCertificatePath = Join-Path $certificateRoot 'ca-cert.pem'
$caCertificatePath = Join-Path $testingDirectory 'testing-ca-cert.pem'
$caKeyPath = Join-Path $testingDirectory 'testing-ca-key.pem'
$caSerialPath = Join-Path $testingDirectory 'testing-ca-cert.srl'
$caBundlePath = Join-Path $certificateRoot 'testing-client-ca-bundle.pem'

foreach ($requiredPath in @($opensslPath, $productionCaCertificatePath)) {
  if (-not (Test-Path -LiteralPath $requiredPath)) {
    throw "Required file was not found: $requiredPath"
  }
}

New-Item -ItemType Directory -Path $testingDirectory -Force | Out-Null

$requestedUsernames = @(
  $Username | ForEach-Object { $_.Trim().ToLowerInvariant() }
)
$existingCertificateOwners = @(
  Get-ChildItem -LiteralPath $testingDirectory -Filter '*-testing-cert.pem' -File |
    ForEach-Object { $_.BaseName -replace '-testing-cert$', '' }
)
if (
  -not (Test-Path -LiteralPath $caKeyPath) -and
  $existingCertificateOwners.Count -gt 0
) {
  if (-not $Renew) {
    throw 'Testing certificates already exist. Use -Renew to rotate the complete testing set.'
  }
  $missingOwners = @(
    $existingCertificateOwners |
      Where-Object { $_ -notin $requestedUsernames }
  )
  if ($missingOwners.Count -gt 0) {
    throw "Renew must include every existing testing user: $($existingCertificateOwners -join ', ')"
  }
}

if (
  -not (Test-Path -LiteralPath $caCertificatePath) -or
  -not (Test-Path -LiteralPath $caKeyPath)
) {
  & $opensslPath req `
    -x509 `
    -newkey rsa:3072 `
    -nodes `
    -sha256 `
    -days 1825 `
    -subj '/CN=Password Manager Testing CA/OU=testing' `
    -keyout $caKeyPath `
    -out $caCertificatePath
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create the dedicated testing CA' }
}

$productionCa = [IO.File]::ReadAllText($productionCaCertificatePath).Trim()
$testingCa = [IO.File]::ReadAllText($caCertificatePath).Trim()
[IO.File]::WriteAllText(
  $caBundlePath,
  "$productionCa`r`n$testingCa`r`n",
  [Text.UTF8Encoding]::new($false)
)

foreach ($rawUsername in $Username) {
  $normalizedUsername = $rawUsername.Trim().ToLowerInvariant()
  if ($normalizedUsername -notmatch '^[a-z0-9][a-z0-9._-]{0,63}$') {
    throw "Invalid username: $rawUsername"
  }

  $prefix = Join-Path $testingDirectory "$normalizedUsername-testing"
  $keyPath = "$prefix-key.pem"
  $requestPath = "$prefix.csr"
  $extensionPath = "$prefix.ext"
  $certificatePath = "$prefix-cert.pem"
  $pfxPath = "$prefix.pfx"
  $targets = @(
    $keyPath,
    $requestPath,
    $extensionPath,
    $certificatePath,
    $pfxPath
  )
  $existingTargets = $targets | Where-Object { Test-Path -LiteralPath $_ }

  if ($existingTargets.Count -gt 0) {
    if (-not $Renew) {
      throw "Testing certificate already exists for $normalizedUsername. Use -Renew to replace it."
    }

    Remove-Item -LiteralPath $existingTargets -Force
  }

  [IO.File]::WriteAllText(
    $extensionPath,
    @(
      'basicConstraints=critical,CA:FALSE'
      'keyUsage=critical,digitalSignature,keyEncipherment'
      'extendedKeyUsage=clientAuth'
      "subjectAltName=URI:urn:pam:user:$normalizedUsername"
      'subjectKeyIdentifier=hash'
      'authorityKeyIdentifier=keyid,issuer'
      ''
    ) -join "`r`n",
    [Text.UTF8Encoding]::new($false)
  )

  & $opensslPath genrsa -out $keyPath 2048
  if ($LASTEXITCODE -ne 0) { throw "Failed to generate key for $normalizedUsername" }

  & $opensslPath req `
    -new `
    -sha256 `
    -key $keyPath `
    -subj '/CN=pam-testing-client/OU=testing' `
    -out $requestPath
  if ($LASTEXITCODE -ne 0) { throw "Failed to generate CSR for $normalizedUsername" }

  $signArguments = @(
    'x509',
    '-req',
    '-sha256',
    '-in', $requestPath,
    '-CA', $caCertificatePath,
    '-CAkey', $caKeyPath,
    '-days', [string]$ValidityDays,
    '-extfile', $extensionPath,
    '-out', $certificatePath
  )
  if (Test-Path -LiteralPath $caSerialPath) {
    $signArguments += @('-CAserial', $caSerialPath)
  } else {
    $signArguments += '-CAcreateserial'
  }

  & $opensslPath @signArguments
  if ($LASTEXITCODE -ne 0) { throw "Failed to sign certificate for $normalizedUsername" }

  $previousPassword = $env:PAM_TESTING_PFX_PASSWORD
  try {
    $env:PAM_TESTING_PFX_PASSWORD = $PfxPassword
    & $opensslPath pkcs12 `
      -export `
      -out $pfxPath `
      -inkey $keyPath `
      -in $certificatePath `
      -certfile $caCertificatePath `
      -name "$normalizedUsername-testing" `
      -passout env:PAM_TESTING_PFX_PASSWORD
    if ($LASTEXITCODE -ne 0) { throw "Failed to export PFX for $normalizedUsername" }
  } finally {
    if ($null -eq $previousPassword) {
      Remove-Item Env:PAM_TESTING_PFX_PASSWORD -ErrorAction SilentlyContinue
    } else {
      $env:PAM_TESTING_PFX_PASSWORD = $previousPassword
    }
  }

  Remove-Item -LiteralPath $keyPath, $requestPath, $extensionPath -Force
  Write-Output "Created testing certificate: $pfxPath"
}

Write-Output 'Testing PFX password: 12345678'
Write-Output 'The PFX files were not imported into the Windows certificate store.'
Write-Output "mTLS CA bundle: $caBundlePath"

Remove-Item -LiteralPath $caKeyPath -Force
Write-Output 'The one-time Testing CA private key was removed after issuance.'
