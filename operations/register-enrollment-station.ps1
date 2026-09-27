[CmdletBinding()]
param(
  [string]$ApiUrl = 'https://localhost:3443',

  [Parameter(Mandatory=$true)]
  [ValidatePattern('^[0-9a-fA-F-]{36}$')]
  [string]$RequestId,

  [Parameter(Mandatory=$true)]
  [ValidatePattern('^pam-enrollment-station-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$')]
  [string]$StationName,

  [ValidateSet('LocalMachine', 'CurrentUser')]
  [string]$CertificateStore = 'LocalMachine',

  [SecureString]$BootstrapCodeSecure
)

$minimumPowerShellMajorVersion = 7
if ($PSVersionTable.PSVersion.Major -lt $minimumPowerShellMajorVersion) {
  if ($null -ne $BootstrapCodeSecure) {
    throw 'Non-interactive Enrollment Station registration must be started directly with PowerShell 7 or newer.'
  }
  $modernPowerShell = Get-Command pwsh.exe -ErrorAction SilentlyContinue
  if ($null -eq $modernPowerShell) {
    throw 'Remote Enrollment Station registration requires PowerShell 7 or newer.'
  }
  & $modernPowerShell.Source -NoLogo -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath `
    -ApiUrl $ApiUrl -RequestId $RequestId -StationName $StationName `
    -CertificateStore $CertificateStore
  if ($LASTEXITCODE -ne 0) {
    throw "Enrollment Station registration failed with exit code $LASTEXITCODE."
  }
  return
}

$ErrorActionPreference = 'Stop'
$temporaryDirectory = Join-Path $env:TEMP "pam-station-bootstrap-$([guid]::NewGuid())"
$secureCode = $null
$codePointer = [IntPtr]::Zero
$bootstrapCode = $null
$privateKey = $null

function Invoke-BootstrapApi {
  param(
    [Parameter(Mandatory=$true)][string]$Path,
    [Parameter(Mandatory=$true)][hashtable]$Body
  )
  Invoke-RestMethod `
    -Method POST `
    -Uri "$($ApiUrl.TrimEnd('/'))$Path" `
    -NoProxy `
    -Headers @{ Authorization = "Bearer $bootstrapCode"; Accept = 'application/json' } `
    -ContentType 'application/json; charset=utf-8' `
    -Body ($Body | ConvertTo-Json -Compress) `
    -TimeoutSec 15
}

function Install-CertificateChain {
  param(
    [Parameter(Mandatory=$true)]
    [string]$CertificateChainPem,

    [Parameter(Mandatory=$true)]
    [ValidateSet('LocalMachine', 'CurrentUser')]
    [string]$StoreLocation
  )

  $certificateBlocks = [regex]::Matches(
    $CertificateChainPem,
    '-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----'
  )
  if ($certificateBlocks.Count -eq 0) {
    throw 'The backend did not return a usable Enrollment Station certificate chain.'
  }

  foreach ($certificateBlock in $certificateBlocks) {
    $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem(
      $certificateBlock.Value
    )
    try {
      $storeName = if ($certificate.Subject -eq $certificate.Issuer) {
        [Security.Cryptography.X509Certificates.StoreName]::Root
      } else {
        [Security.Cryptography.X509Certificates.StoreName]::CertificateAuthority
      }
      $location = [Security.Cryptography.X509Certificates.StoreLocation]::$StoreLocation
      $store = [Security.Cryptography.X509Certificates.X509Store]::new(
        $storeName,
        $location
      )
      try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $existing = $store.Certificates.Find(
          [Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,
          $certificate.Thumbprint,
          $false
        )
        if ($existing.Count -eq 0) {
          $store.Add($certificate)
        }
      } finally {
        $store.Close()
      }
    } finally {
      $certificate.Dispose()
    }
  }
}

if ($CertificateStore -eq 'LocalMachine') {
  $administrator = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent()
  )
  if (-not $administrator.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated terminal for the LocalMachine certificate store.'
  }
}

New-Item -ItemType Directory -Path $temporaryDirectory -Force | Out-Null

try {
  $secureCode = if ($null -ne $BootstrapCodeSecure) {
    $BootstrapCodeSecure
  } else {
    Read-Host 'Одноразовый код регистрации станции' -AsSecureString
  }
  $codePointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureCode)
  $bootstrapCode = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($codePointer)
  if ([string]::IsNullOrWhiteSpace($bootstrapCode)) {
    throw 'The one-time bootstrap code is empty.'
  }
  $infPath = Join-Path $temporaryDirectory 'station.inf'
  $csrPath = Join-Path $temporaryDirectory 'station.csr'
  $certificatePath = Join-Path $temporaryDirectory 'station-cert.pem'
  $inf = @"
[Version]
Signature="`$Windows NT`$"

[NewRequest]
Subject = "CN=$StationName"
KeyAlgorithm = RSA
KeyLength = 3072
HashAlgorithm = sha256
KeySpec = 1
KeyUsage = 0x80
MachineKeySet = $(if ($CertificateStore -eq 'LocalMachine') { 'TRUE' } else { 'FALSE' })
Exportable = FALSE
ProviderName = "Microsoft Software Key Storage Provider"
RequestType = PKCS10
FriendlyName = "Lightweight PAM Remote Enrollment Station"

[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.2
"@
  [IO.File]::WriteAllText($infPath, $inf, [Text.UTF8Encoding]::new($false))
  $storeSwitch = if ($CertificateStore -eq 'LocalMachine') { '-machine' } else { '-user' }
  & certreq.exe $storeSwitch -new $infPath $csrPath
  if ($LASTEXITCODE -ne 0) { throw 'Creation of the local station CSR failed.' }

  $csrPem = Get-Content -LiteralPath $csrPath -Raw
  $issued = Invoke-BootstrapApi `
    -Path "/station-bootstrap/$RequestId/csr" `
    -Body @{ csrPem = $csrPem }
  if ([string]::IsNullOrWhiteSpace([string]$issued.certificate) -or
      [string]::IsNullOrWhiteSpace([string]$issued.certificateChain) -or
      [string]::IsNullOrWhiteSpace([string]$issued.challenge)) {
    throw 'The backend returned an incomplete station certificate response.'
  }

  Install-CertificateChain `
    -CertificateChainPem ([string]$issued.certificateChain) `
    -StoreLocation $CertificateStore

  [IO.File]::WriteAllText(
    $certificatePath,
    [string]$issued.certificate,
    [Text.UTF8Encoding]::new($false)
  )
  & certreq.exe $storeSwitch -accept $certificatePath
  if ($LASTEXITCODE -ne 0) {
    throw 'Windows could not bind the station certificate to its local private key.'
  }

  $publicCertificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
    $certificatePath
  )
  $storePath = "Cert:\$CertificateStore\My"
  $installed = Get-ChildItem -LiteralPath $storePath |
    Where-Object Thumbprint -eq $publicCertificate.Thumbprint |
    Select-Object -First 1
  if ($null -eq $installed -or -not $installed.HasPrivateKey) {
    throw 'The station certificate was not installed with its local private key.'
  }

  $challenge = [Convert]::FromBase64String([string]$issued.challenge)
  $privateKey = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey(
    $installed
  )
  if ($null -eq $privateKey) {
    throw 'The station RSA private key is unavailable.'
  }
  $signature = $privateKey.SignData(
    $challenge,
    [Security.Cryptography.HashAlgorithmName]::SHA256,
    [Security.Cryptography.RSASignaturePadding]::Pkcs1
  )
  $completed = Invoke-BootstrapApi `
    -Path "/station-bootstrap/$RequestId/proof" `
    -Body @{
      challenge = [Convert]::ToBase64String($challenge)
      signature = [Convert]::ToBase64String($signature)
    }

  Write-Output 'Enrollment Station registration completed.'
  Write-Output "Station: $($completed.name)"
  Write-Output "Host: $($completed.hostName)"
  Write-Output "Status: $($completed.status)"
  Write-Output "Certificate store: $storePath"
  Write-Output "Certificate serial: $($installed.SerialNumber)"
  Write-Output 'The CA private key and station private key were not transferred.'
} finally {
  if ($null -ne $privateKey) { $privateKey.Dispose() }
  if ($null -ne $codePointer -and $codePointer -ne [IntPtr]::Zero) {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($codePointer)
  }
  $bootstrapCode = $null
  $secureCode = $null
  if (Test-Path -LiteralPath $temporaryDirectory) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force
  }
}
