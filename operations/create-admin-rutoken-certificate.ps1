[CmdletBinding()]
param(
  [ValidatePattern('^[a-zA-Z0-9._-]+$')]
  [string]$Username = 'admin1',

  [ValidateRange(30, 825)]
  [int]$ValidityDays = 825,

  [string]$ProviderName = 'Aktiv ruToken CSP v1.0'
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$certificateDirectory = Join-Path $projectRoot 'backend\certs'
$opensslPath = 'C:\Program Files\Git\usr\bin\openssl.exe'
$caCertificatePath = Join-Path $certificateDirectory 'ca-cert.pem'
$caKeyPath = Join-Path $certificateDirectory 'ca-key.pem'
$caSerialPath = Join-Path $certificateDirectory 'ca-cert.srl'
$requestInfPath = Join-Path $certificateDirectory "$Username-rutoken.inf"
$requestPath = Join-Path $certificateDirectory "$Username-rutoken.csr"
$extensionPath = Join-Path $certificateDirectory "$Username-rutoken-client.ext"
$certificatePath = Join-Path $certificateDirectory "$Username-rutoken-cert.pem"
$policyScriptPath = Join-Path $PSScriptRoot 'enable-admin-rutoken-policy.ps1'
$repairBindingScriptPath = Join-Path $PSScriptRoot 'repair-admin-rutoken-binding.ps1'

foreach ($requiredPath in @(
  $opensslPath,
  $caCertificatePath,
  $caKeyPath,
  $policyScriptPath,
  $repairBindingScriptPath
)) {
  if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
    throw "Required file was not found: $requiredPath"
  }
}

$rutokenControlCenter = @(Get-Process -Name 'rtcontrolcenter' -ErrorAction SilentlyContinue)
if ($rutokenControlCenter.Count -gt 0) {
  throw 'Close Rutoken Control Center before issuing the certificate. It can hold the token and block the CSP PIN/key-generation request. After closing it, verify that rtcontrolcenter.exe is no longer running and start this script again.'
}

$providerList = (& certutil.exe -csplist 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0 -or $providerList -notmatch [regex]::Escape($ProviderName)) {
  throw "Cryptographic provider '$ProviderName' is not installed. Install the Rutoken driver/CSP before issuing the certificate."
}

function Get-PublicKeyFingerprint {
  param(
    [Parameter(Mandatory = $true)]
    [System.Security.Cryptography.RSA]$Rsa
  )

  $parameters = $Rsa.ExportParameters($false)
  $sha256 = [System.Security.Cryptography.SHA256]::Create()
  try {
    return [Convert]::ToBase64String($sha256.ComputeHash($parameters.Modulus))
  } finally {
    $sha256.Dispose()
  }
}

function Get-ProviderContainerNames {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Provider
  )

  $lines = @(& certutil.exe -user -csp $Provider -key 2>&1)
  if ($LASTEXITCODE -ne 0) {
    throw "Failed to enumerate key containers from '$Provider'."
  }

  $containers = [System.Collections.Generic.List[string]]::new()
  for ($index = 0; $index -lt ($lines.Count - 1); $index += 1) {
    $line = [string]$lines[$index]
    $nextLine = [string]$lines[$index + 1]
    $containerMatch = [regex]::Match(
      $line,
      '^\s{2}(\S.*?)(?:\s+\[.*\])?\s*$'
    )
    if ($containerMatch.Success -and $nextLine -match '^\s{2}RSA\s*$') {
      $containerName = $containerMatch.Groups[1].Value.Trim()
      if (-not [string]::IsNullOrWhiteSpace($containerName)) {
        $containers.Add($containerName)
      }
    }
  }

  return @($containers | Select-Object -Unique)
}

function Get-PamUserSanIdentity($certificate) {
  $san = $certificate.Extensions |
    Where-Object { $_.Oid.Value -eq '2.5.29.17' } |
    Select-Object -First 1
  if (-not $san) { return $null }
  $matches = [regex]::Matches(
    $san.Format($false),
    'urn:pam:user:([a-z0-9][a-z0-9._-]{0,63})',
    [Text.RegularExpressions.RegexOptions]::IgnoreCase
  )
  if ($matches.Count -ne 1) { return $null }
  return $matches[0].Groups[1].Value.ToLowerInvariant()
}

$existingAdminCertificates = @(Get-ChildItem -Path Cert:\CurrentUser\My | Where-Object {
  (Get-PamUserSanIdentity $_) -eq $Username.ToLowerInvariant() -and
  $_.NotAfter -gt (Get-Date)
})
$providerContainers = @(Get-ProviderContainerNames -Provider $ProviderName)
$matchingCertificate = $null
$matchingContainer = $null

foreach ($candidateCertificate in $existingAdminCertificates) {
  $certificateRsa = $null
  try {
    $certificateRsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey(
      $candidateCertificate
    )
    if ($null -eq $certificateRsa) {
      continue
    }
    $certificateFingerprint = Get-PublicKeyFingerprint -Rsa $certificateRsa
  } finally {
    if ($null -ne $certificateRsa) {
      $certificateRsa.Dispose()
    }
  }

  foreach ($containerName in $providerContainers) {
    $containerRsa = $null
    try {
      $csp = [System.Security.Cryptography.CspParameters]::new(
        1,
        $ProviderName,
        $containerName
      )
      $csp.KeyNumber = 1
      $csp.Flags = [System.Security.Cryptography.CspProviderFlags]::UseExistingKey
      $containerRsa = [System.Security.Cryptography.RSACryptoServiceProvider]::new($csp)
      if ((Get-PublicKeyFingerprint -Rsa $containerRsa) -eq $certificateFingerprint) {
        $matchingCertificate = $candidateCertificate
        $matchingContainer = $containerName
        break
      }
    } catch {
      Write-Verbose "Container '$containerName' could not be inspected: $($_.Exception.Message)"
    } finally {
      if ($null -ne $containerRsa) {
        $containerRsa.Dispose()
      }
    }
  }

  if ($null -ne $matchingCertificate) {
    break
  }
}

if ($null -ne $matchingCertificate -and -not [string]::IsNullOrWhiteSpace($matchingContainer)) {
  Write-Output "A matching Rutoken private-key container already exists: $matchingContainer"
  & $repairBindingScriptPath `
    -CertificateThumbprint $matchingCertificate.Thumbprint `
    -ContainerName $matchingContainer `
    -ProviderName $ProviderName
  if ($LASTEXITCODE -ne 0) {
    throw 'The existing Rutoken key was found, but the Windows certificate binding could not be repaired.'
  }

  & $policyScriptPath `
    -CertificateThumbprint $matchingCertificate.Thumbprint `
    -AdminUsername $Username `
    -ConfirmPrivateKeyIsOnRutoken
  if ($LASTEXITCODE -ne 0) {
    throw 'The certificate binding was repaired, but the backend hardware allowlist was not updated.'
  }

  Write-Output 'Existing admin certificate is now bound to its Rutoken private-key container.'
  Write-Output 'No new certificate or private key was created.'
  Write-Output 'Restart the backend and fully close the browser before testing admin1 login.'
  return
}

$existingArtifacts = @(
  $requestInfPath,
  $requestPath,
  $extensionPath,
  $certificatePath
) | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf }

if ($existingArtifacts.Count -gt 0) {
  $archiveDirectory = Join-Path `
    (Join-Path $certificateDirectory 'archive') `
    "$Username-rutoken-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
  New-Item -ItemType Directory -Path $archiveDirectory -Force | Out-Null

  foreach ($artifact in $existingArtifacts) {
    Move-Item -LiteralPath $artifact -Destination $archiveDirectory
  }

  Write-Output "Previous Rutoken certificate artifacts archived: $archiveDirectory"
}

$requestInf = @"
[Version]
Signature="`$Windows NT`$"

[NewRequest]
Subject = "CN=$Username"
KeyAlgorithm = RSA
KeyLength = 2048
HashAlgorithm = sha256
KeySpec = 1
KeyUsage = 0xa0
MachineKeySet = FALSE
Exportable = FALSE
ProviderName = "$ProviderName"
ProviderType = 1
RequestType = PKCS10
SMIME = FALSE
UseExistingKeySet = FALSE
FriendlyName = "$Username Rutoken mTLS"

[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.2
"@

[System.IO.File]::WriteAllText(
  $requestInfPath,
  $requestInf,
  [System.Text.UTF8Encoding]::new($false)
)

[System.IO.File]::WriteAllText(
  $extensionPath,
  @"
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
subjectAltName=URI:urn:pam:user:$Username
"@,
  [System.Text.UTF8Encoding]::new($false)
)

Write-Output 'Rutoken will request its PIN while creating the non-exportable private key.'
Write-Output 'The PIN dialog can open behind the terminal. If it does not appear, use Alt+Tab and check the Windows taskbar.'
& certreq.exe -user -new $requestInfPath $requestPath
if ($LASTEXITCODE -ne 0) {
  throw 'Rutoken certificate request creation failed. No software-key fallback was used.'
}

$signArguments = @(
  'x509',
  '-req',
  '-sha256',
  '-in',
  $requestPath,
  '-CA',
  $caCertificatePath,
  '-CAkey',
  $caKeyPath,
  '-days',
  [string]$ValidityDays,
  '-extfile',
  $extensionPath,
  '-out',
  $certificatePath
)

if (Test-Path -LiteralPath $caSerialPath -PathType Leaf) {
  $signArguments += @('-CAserial', $caSerialPath)
} else {
  $signArguments += '-CAcreateserial'
}

& $opensslPath @signArguments
if ($LASTEXITCODE -ne 0) {
  throw 'The project CA failed to sign the Rutoken certificate request.'
}

& certreq.exe -user -accept $certificatePath
if ($LASTEXITCODE -ne 0) {
  throw 'Windows failed to bind the issued certificate to the pending Rutoken private key.'
}

$issuedCertificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
  $certificatePath
)
$installedCertificate = Get-ChildItem -Path Cert:\CurrentUser\My | Where-Object {
  $_.Thumbprint -eq $issuedCertificate.Thumbprint
} | Select-Object -First 1

if ($null -eq $installedCertificate -or -not $installedCertificate.HasPrivateKey) {
  throw 'The issued certificate was not installed with an accessible private key.'
}

$rsa = $null
try {
  $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey(
    $installedCertificate
  )
  if ($null -eq $rsa) {
    throw 'Windows did not expose the Rutoken RSA private key.'
  }

  if ($rsa -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
    $actualProvider = $rsa.CspKeyContainerInfo.ProviderName
    $actualContainer = $rsa.CspKeyContainerInfo.KeyContainerName
    $isHardwareBacked = $rsa.CspKeyContainerInfo.HardwareDevice -or
      $rsa.CspKeyContainerInfo.Removable -or
      $actualProvider -match 'Rutoken|Aktiv|Smart Card'
  } elseif ($rsa -is [System.Security.Cryptography.RSACng]) {
    $actualProvider = $rsa.Key.Provider.Provider
    $actualContainer = $rsa.Key.KeyName
    $isHardwareBacked = $actualProvider -match 'Rutoken|Aktiv|Smart Card'
  } else {
    $actualProvider = $rsa.GetType().FullName
    $actualContainer = $null
    $isHardwareBacked = $false
  }
} finally {
  if ($null -ne $rsa) {
    $rsa.Dispose()
  }
}

if (-not $isHardwareBacked) {
  throw "Certificate issuance completed, but Windows bound the key to '$actualProvider' instead of the Rutoken provider. The backend allowlist was not changed."
}

& $policyScriptPath `
  -CertificateThumbprint $installedCertificate.Thumbprint `
  -AdminUsername $Username `
  -ConfirmPrivateKeyIsOnRutoken
if ($LASTEXITCODE -ne 0) {
  throw 'The certificate was issued, but the backend hardware allowlist was not updated.'
}

Write-Output "Rutoken mTLS certificate issued for URI SAN urn:pam:user:$Username."
Write-Output "Thumbprint: $($installedCertificate.Thumbprint)"
Write-Output "Serial number: $($installedCertificate.SerialNumber)"
Write-Output "Provider: $actualProvider"
Write-Output "Container: $actualContainer"
Write-Output "Public certificate: $certificatePath"
Write-Output 'No private key was written to the project directory.'
Write-Output 'Restart the backend, fully close the browser, and verify the new certificate before revoking the old software certificate.'
