param(
  [string]$AdminUsername = 'admin1',
  [int]$ValidityDays = 365
)

$ErrorActionPreference = 'Stop'

if ($AdminUsername -notmatch '^[a-z][a-z0-9._-]{0,63}$') {
  throw 'Test administrator username has an unsupported format.'
}
if ($ValidityDays -lt 1 -or $ValidityDays -gt 825) {
  throw 'ValidityDays must be between 1 and 825.'
}

$projectRoot = Split-Path -Parent $PSScriptRoot
$certificateDirectory = Join-Path $projectRoot 'backend\certs'
$caCertificatePath = Join-Path $certificateDirectory 'ca-cert.pem'
$caKeyPath = Join-Path $certificateDirectory 'ca-key.pem'
$caSerialPath = Join-Path $certificateDirectory 'ca-cert.srl'
$opensslPath = 'C:\Program Files\Git\usr\bin\openssl.exe'
$friendlyName = "$AdminUsername PAM demonstration certificate"
$legacyFriendlyName = "$AdminUsername PAM test software certificate"
$expectedIssuer = 'CN=Password Manager Development CA'

foreach ($requiredPath in @($opensslPath, $caCertificatePath, $caKeyPath)) {
  if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
    throw "Required certificate file was not found: $requiredPath"
  }
}

function Write-PemCertificate {
  param(
    [Parameter(Mandatory)]
    [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,

    [Parameter(Mandatory)]
    [string]$Path
  )

  $body = [Convert]::ToBase64String(
    $Certificate.Export(
      [Security.Cryptography.X509Certificates.X509ContentType]::Cert
    ),
    [Base64FormattingOptions]::InsertLineBreaks
  )
  [IO.File]::WriteAllText(
    $Path,
    "-----BEGIN CERTIFICATE-----`r`n$body`r`n-----END CERTIFICATE-----`r`n",
    [Text.UTF8Encoding]::new($false)
  )
}

function Remove-OtherAdministratorPublicCertificates {
  param(
    [Parameter(Mandatory)][string]$KeepPath
  )

  $resolvedKeepPath = [IO.Path]::GetFullPath($KeepPath)
  Get-ChildItem -LiteralPath $certificateDirectory -File -Filter "$AdminUsername-test-software-*-cert.pem" |
    Where-Object { $_.FullName -ne $resolvedKeepPath } |
    Remove-Item -Force
}

function Invoke-OpenSsl {
  param(
    [Parameter(Mandatory)]
    [string[]]$Arguments,

    [string]$StandardInput
  )

  $previousPreference = $ErrorActionPreference
  try {
    $ErrorActionPreference = 'Continue'
    if ($PSBoundParameters.ContainsKey('StandardInput')) {
      $StandardInput | & $opensslPath @Arguments 2>&1 | Out-Null
    } else {
      & $opensslPath @Arguments 2>&1 | Out-Null
    }
    return $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previousPreference
  }
}

function Hide-LegacyTestAdministratorCertificate {
  $legacyCertificates = @(
    Get-ChildItem Cert:\CurrentUser\My |
      Where-Object {
        $_.Subject -eq 'CN=pam-test-admin.corp.test' -and
        $_.Issuer -eq $expectedIssuer
      }
  )
  if ($legacyCertificates.Count -eq 0) { return }

  $personalStore = [Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
  $archiveStore = [Security.Cryptography.X509Certificates.X509Store]::new('Disallowed', 'CurrentUser')
  try {
    $personalStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    $archiveStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    foreach ($certificate in $legacyCertificates) {
      $archiveStore.Add($certificate)
      $personalStore.Remove($certificate)
    }
  } finally {
    $archiveStore.Close()
    $personalStore.Close()
  }
}

function Get-CertificatePrivateKeyProviderName {
  param(
    [Parameter(Mandatory)]
    [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
  )

  $privateKey = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
  if ($null -eq $privateKey) { return $null }
  try {
    if ($privateKey -is [Security.Cryptography.RSACng]) {
      return $privateKey.Key.Provider.Provider
    }
    if ($privateKey -is [Security.Cryptography.RSACryptoServiceProvider]) {
      return $privateKey.CspKeyContainerInfo.ProviderName
    }
    return $privateKey.GetType().FullName
  } finally {
    $privateKey.Dispose()
  }
}

function Hide-OtherAdministratorSoftwareCertificates {
  param(
    [Parameter(Mandatory)][string]$KeepThumbprint
  )

  $duplicates = @(
    Get-ChildItem Cert:\CurrentUser\My |
      Where-Object {
        $_.Thumbprint -ne $KeepThumbprint -and
        $_.Subject -eq "CN=$AdminUsername" -and
        $_.Issuer -eq $expectedIssuer -and
        $_.HasPrivateKey -and
        (Get-CertificatePrivateKeyProviderName -Certificate $_) -eq
          'Microsoft Software Key Storage Provider'
      }
  )
  if ($duplicates.Count -eq 0) { return }

  $personalStore = [Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
  $archiveStore = [Security.Cryptography.X509Certificates.X509Store]::new('Disallowed', 'CurrentUser')
  try {
    $personalStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    $archiveStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    foreach ($certificate in $duplicates) {
      $archiveStore.Add($certificate)
      $personalStore.Remove($certificate)
    }
  } finally {
    $archiveStore.Close()
    $personalStore.Close()
  }
}

$existing = Get-ChildItem Cert:\CurrentUser\My |
  Where-Object {
    $_.FriendlyName -in @($friendlyName, $legacyFriendlyName) -and
    $_.Subject -eq "CN=$AdminUsername" -and
    $_.Issuer -eq $expectedIssuer -and
    $_.HasPrivateKey -and
    (Get-CertificatePrivateKeyProviderName -Certificate $_) -eq
      'Microsoft Software Key Storage Provider' -and
    $_.NotAfter -gt (Get-Date).AddDays(7)
  } |
  Sort-Object NotAfter -Descending |
  Select-Object -First 1

if ($null -ne $existing) {
  $existing.FriendlyName = $friendlyName
  Hide-LegacyTestAdministratorCertificate
  Hide-OtherAdministratorSoftwareCertificates -KeepThumbprint $existing.Thumbprint
  $serial = ($existing.SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
  $publicPath = Join-Path $certificateDirectory "$AdminUsername-test-software-$serial-cert.pem"
  if (-not (Test-Path -LiteralPath $publicPath -PathType Leaf)) {
    Write-PemCertificate -Certificate $existing -Path $publicPath
  }
  Remove-OtherAdministratorPublicCertificates -KeepPath $publicPath
  Write-Output $serial
  exit 0
}

$temporaryDirectory = Join-Path (
  [IO.Path]::GetTempPath()
) "pam-test-admin-$([guid]::NewGuid().ToString('N'))"
[void](New-Item -ItemType Directory -Path $temporaryDirectory)

try {
  $keyPath = Join-Path $temporaryDirectory 'admin-key.pem'
  $requestPath = Join-Path $temporaryDirectory 'admin.csr'
  $extensionPath = Join-Path $temporaryDirectory 'admin.ext'
  $certificatePath = Join-Path $temporaryDirectory 'admin-cert.pem'
  $pfxPath = Join-Path $temporaryDirectory 'admin.pfx'
  $passwordBytes = New-Object byte[] 32
  $random = [Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $random.GetBytes($passwordBytes)
  } finally {
    $random.Dispose()
  }
  $pfxPassword = [Convert]::ToBase64String($passwordBytes)

  [IO.File]::WriteAllLines(
    $extensionPath,
    @(
      'basicConstraints=critical,CA:FALSE',
      'keyUsage=critical,digitalSignature,keyEncipherment',
      'extendedKeyUsage=clientAuth',
      "subjectAltName=URI:urn:pam:user:$AdminUsername"
    ),
    [Text.UTF8Encoding]::new($false)
  )

  if ((Invoke-OpenSsl -Arguments @('genrsa', '-out', $keyPath, '2048')) -ne 0) {
    throw 'Failed to generate the administrator demonstration key.'
  }
  if (
    (Invoke-OpenSsl -Arguments @(
      'req', '-new', '-sha256',
      '-key', $keyPath,
      '-subj', "/CN=$AdminUsername",
      '-out', $requestPath
    )) -ne 0
  ) {
    throw 'Failed to create the administrator demonstration CSR.'
  }

  $signArguments = @(
    'x509', '-req', '-sha256',
    '-in', $requestPath,
    '-CA', $caCertificatePath,
    '-CAkey', $caKeyPath,
    '-days', [string]$ValidityDays,
    '-extfile', $extensionPath,
    '-out', $certificatePath
  )
  if (Test-Path -LiteralPath $caSerialPath -PathType Leaf) {
    $signArguments += @('-CAserial', $caSerialPath)
  } else {
    $signArguments += '-CAcreateserial'
  }
  if ((Invoke-OpenSsl -Arguments $signArguments) -ne 0) {
    throw 'Failed to sign the administrator demonstration certificate.'
  }

  $previousPfxPassword = $env:PAM_TEST_ADMIN_PFX_PASSWORD
  try {
    $env:PAM_TEST_ADMIN_PFX_PASSWORD = $pfxPassword
    if (
      (Invoke-OpenSsl -Arguments @(
        'pkcs12', '-export',
        '-out', $pfxPath,
        '-inkey', $keyPath,
        '-in', $certificatePath,
        '-certfile', $caCertificatePath,
        '-name', $friendlyName,
        '-passout', 'env:PAM_TEST_ADMIN_PFX_PASSWORD'
      )) -ne 0
    ) {
      throw 'Failed to create the administrator demonstration PFX.'
    }
  } finally {
    if ($null -eq $previousPfxPassword) {
      Remove-Item Env:PAM_TEST_ADMIN_PFX_PASSWORD -ErrorAction SilentlyContinue
    } else {
      $env:PAM_TEST_ADMIN_PFX_PASSWORD = $previousPfxPassword
    }
  }

  $securePassword = ConvertTo-SecureString $pfxPassword -AsPlainText -Force
  $installed = Import-PfxCertificate -FilePath $pfxPath -CertStoreLocation Cert:\CurrentUser\My -Password $securePassword
  if ($null -eq $installed -or -not $installed.HasPrivateKey) {
    throw 'The administrator demonstration certificate was not installed with its private key.'
  }
  $installed.FriendlyName = $friendlyName
  Hide-LegacyTestAdministratorCertificate
  Hide-OtherAdministratorSoftwareCertificates -KeepThumbprint $installed.Thumbprint
  $serial = ($installed.SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
  $publicPath = Join-Path $certificateDirectory "$AdminUsername-test-software-$serial-cert.pem"
  Write-PemCertificate -Certificate $installed -Path $publicPath
  Remove-OtherAdministratorPublicCertificates -KeepPath $publicPath
  Write-Output $serial
} finally {
  if (Test-Path -LiteralPath $temporaryDirectory) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force
  }
  $pfxPassword = $null
  $securePassword = $null
}
