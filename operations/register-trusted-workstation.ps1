param(
  [string]$ApiUrl = 'https://127.0.0.1:3000',
  [string]$Name = $env:COMPUTERNAME,
  [Guid]$DeviceId = [Guid]::NewGuid(),
  [ValidateRange(1, 825)]
  [int]$ValidityDays = 365,
  [string]$AdministratorCertificateThumbprint,
  [string]$ServerCaCertificatePath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type -AssemblyName System.Net.Http

if ($env:OS -ne 'Windows_NT') {
  throw 'This enrollment adapter requires Windows. The server-side mTLS protocol is OS-independent; Linux can use a TPM2 PKCS#11/OpenSSL provider.'
}
if ([string]::IsNullOrWhiteSpace($Name)) {
  throw 'Specify a trusted workstation name.'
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

if ($ServerCaCertificatePath) {
  $resolvedServerCaPath = (Resolve-Path -LiteralPath $ServerCaCertificatePath).Path
  $serverCa = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
    $resolvedServerCaPath
  )
  try {
    $basicConstraints = $serverCa.Extensions |
      Where-Object { $_.Oid.Value -eq '2.5.29.19' } |
      Select-Object -First 1
    if (-not $basicConstraints -or -not $basicConstraints.CertificateAuthority) {
      throw 'The supplied certificate is not a certificate authority.'
    }
    if ($serverCa.NotAfter -le (Get-Date)) {
      throw 'The supplied CA certificate has expired.'
    }
    Import-Certificate `
      -FilePath $resolvedServerCaPath `
      -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
    Write-Output "Server CA trusted for the current Windows user: $($serverCa.Subject)"
  } finally {
    $serverCa.Dispose()
  }
}

$adminCertificate = if ($AdministratorCertificateThumbprint) {
  $normalized = $AdministratorCertificateThumbprint -replace '[^0-9A-Fa-f]', ''
  Get-ChildItem Cert:\CurrentUser\My |
    Where-Object { ($_.Thumbprint -replace '[^0-9A-Fa-f]', '') -eq $normalized } |
    Select-Object -First 1
} else {
  Get-ChildItem Cert:\CurrentUser\My |
    Where-Object {
      $_.HasPrivateKey -and
      $_.NotAfter -gt (Get-Date) -and
      (Get-PamUserSanIdentity $_) -eq 'admin1'
    } |
    Sort-Object NotAfter -Descending |
    Select-Object -First 1
}
if (-not $adminCertificate -or -not $adminCertificate.HasPrivateKey) {
  throw 'A valid administrator client certificate with a private key was not found. Pass -AdministratorCertificateThumbprint.'
}
Write-Output "Administrator certificate selected: $($adminCertificate.Subject); issuer: $($adminCertificate.Issuer); thumbprint: $($adminCertificate.Thumbprint)"

$temporaryDirectory = Join-Path $env:TEMP "pam-device-enrollment-$([Guid]::NewGuid().ToString('N'))"
$containerName = "pam-device-$($DeviceId.ToString())"
$requestPath = Join-Path $temporaryDirectory 'device.csr'
$requestConfigurationPath = Join-Path $temporaryDirectory 'device.inf'
$certificatePath = Join-Path $temporaryDirectory 'device.cer'
$chainPath = Join-Path $temporaryDirectory 'device-chain.cer'
$localAgentContainerName = "pam-local-agent-$($DeviceId.ToString())"
$localAgentRequestPath = Join-Path $temporaryDirectory 'local-agent.csr'
$localAgentRequestConfigurationPath = Join-Path $temporaryDirectory 'local-agent.inf'
$localAgentCertificatePath = Join-Path $temporaryDirectory 'local-agent.cer'
$localAgentChainPath = Join-Path $temporaryDirectory 'local-agent-chain.cer'

function Invoke-PamApi {
  param(
    [Parameter(Mandatory=$true)][string]$Path,
    [Parameter(Mandatory=$true)][hashtable]$Body
  )
  $curlPath = Join-Path $env:SystemRoot 'System32\curl.exe'
  if (-not (Test-Path -LiteralPath $curlPath -PathType Leaf)) {
    throw 'Windows curl.exe is required for client-certificate mTLS enrollment.'
  }
  $requestId = [Guid]::NewGuid().ToString('N')
  $requestBodyPath = Join-Path $temporaryDirectory "api-$requestId-request.json"
  $responseBodyPath = Join-Path $temporaryDirectory "api-$requestId-response.json"
  $json = $Body | ConvertTo-Json -Depth 6 -Compress
  [IO.File]::WriteAllText(
    $requestBodyPath,
    $json,
    [Text.UTF8Encoding]::new($false)
  )
  $certificateStorePath =
    "CurrentUser\MY\$(($adminCertificate.Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant())"
  try {
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
      $curlOutput = & $curlPath `
        '--silent' `
        '--show-error' `
        '--tlsv1.2' `
        '--ssl-revoke-best-effort' `
        '--request' 'POST' `
        '--url' "$($ApiUrl.TrimEnd('/'))$Path" `
        '--cert' $certificateStorePath `
        '--header' 'Accept: application/json' `
        '--header' 'Content-Type: application/json' `
        '--data-binary' "@$requestBodyPath" `
        '--output' $responseBodyPath `
        '--write-out' '%{http_code}' `
        2>&1
      $curlExitCode = $LASTEXITCODE
    } finally {
      $ErrorActionPreference = $previousErrorActionPreference
    }
    $curlText = ($curlOutput | Out-String).Trim()
    $responseBody = if (Test-Path -LiteralPath $responseBodyPath) {
      [IO.File]::ReadAllText($responseBodyPath)
    } else {
      ''
    }
    $httpStatus = 0
    if (
      $curlExitCode -ne 0 -or
      -not [int]::TryParse($curlText, [ref]$httpStatus)
    ) {
      throw "curl.exe could not establish the PAM mTLS connection (exit $curlExitCode): $curlText"
    }
    if ($httpStatus -lt 200 -or $httpStatus -ge 300) {
      throw "PAM API returned HTTP ${httpStatus}: $responseBody"
    }
    return $responseBody | ConvertFrom-Json
  } finally {
    Remove-Item -LiteralPath $requestBodyPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $responseBodyPath -Force -ErrorAction SilentlyContinue
  }
}

try {
  [void](New-Item -ItemType Directory -Path $temporaryDirectory)
  $configuration = @"
[Version]
Signature="`$Windows NT`$"
[NewRequest]
Subject = "CN=$($DeviceId.ToString()).pam-device.corp.test"
KeyLength = 2048
KeyAlgorithm = RSA
ProviderName = "Microsoft Platform Crypto Provider"
KeyContainer = "$containerName"
MachineKeySet = FALSE
Exportable = FALSE
KeySpec = 1
RequestType = PKCS10
HashAlgorithm = SHA256
KeyUsage = 0xa0
Silent = FALSE
[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.2
"@
  [IO.File]::WriteAllText(
    $requestConfigurationPath,
    $configuration,
    [Text.UTF8Encoding]::new($false)
  )

  Write-Output 'TPM may request confirmation while creating the non-exportable workstation key.'
  & certreq.exe -user -new $requestConfigurationPath $requestPath | Out-Null
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $requestPath)) {
    throw 'Windows could not create the workstation TPM key and PKCS#10 CSR.'
  }
  $requestText = [IO.File]::ReadAllText($requestPath).Trim()
  if ($requestText -match '^-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----') {
    $csrPem = $requestText
  } else {
    $csrBody = [Convert]::ToBase64String(
      [IO.File]::ReadAllBytes($requestPath),
      [Base64FormattingOptions]::InsertLineBreaks
    )
    $csrPem = "-----BEGIN CERTIFICATE REQUEST-----`r`n$csrBody`r`n-----END CERTIFICATE REQUEST-----`r`n"
  }

  $localAgentConfiguration = @"
[Version]
Signature="`$Windows NT`$"
[NewRequest]
Subject = "CN=localhost"
KeyLength = 2048
KeyAlgorithm = RSA
ProviderName = "Microsoft Platform Crypto Provider"
KeyContainer = "$localAgentContainerName"
MachineKeySet = FALSE
Exportable = FALSE
KeySpec = 1
RequestType = PKCS10
HashAlgorithm = SHA256
KeyUsage = 0xa0
Silent = FALSE
[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.1
"@
  [IO.File]::WriteAllText(
    $localAgentRequestConfigurationPath,
    $localAgentConfiguration,
    [Text.UTF8Encoding]::new($false)
  )
  Write-Output 'TPM may request confirmation while creating the non-exportable local-agent HTTPS key.'
  & certreq.exe -user -new $localAgentRequestConfigurationPath $localAgentRequestPath | Out-Null
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $localAgentRequestPath)) {
    throw 'Windows could not create the local-agent TPM key and PKCS#10 CSR.'
  }
  $localAgentRequestText = [IO.File]::ReadAllText($localAgentRequestPath).Trim()
  if ($localAgentRequestText -match '^-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----') {
    $localAgentCsrPem = $localAgentRequestText
  } else {
    $localAgentCsrBody = [Convert]::ToBase64String(
      [IO.File]::ReadAllBytes($localAgentRequestPath),
      [Base64FormattingOptions]::InsertLineBreaks
    )
    $localAgentCsrPem = "-----BEGIN CERTIFICATE REQUEST-----`r`n$localAgentCsrBody`r`n-----END CERTIFICATE REQUEST-----`r`n"
  }

  $issued = Invoke-PamApi -Path '/admin/trusted-devices/issue' -Body @{
    deviceId = $DeviceId.ToString()
    name = $Name
    platform = 'WINDOWS'
    assuranceLevel = 'TPM_DECLARED'
    csrPem = $csrPem
    localAgentCsrPem = $localAgentCsrPem
    validityDays = $ValidityDays
  }
  [IO.File]::WriteAllText($chainPath, [string]$issued.certificateChain, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText($certificatePath, [string]$issued.certificate, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText($localAgentChainPath, [string]$issued.localAgentCertificateChain, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText($localAgentCertificatePath, [string]$issued.localAgentCertificate, [Text.UTF8Encoding]::new($false))
  Import-Certificate -FilePath $chainPath -CertStoreLocation Cert:\CurrentUser\CA -ErrorAction SilentlyContinue | Out-Null
  Import-Certificate -FilePath $localAgentChainPath -CertStoreLocation Cert:\CurrentUser\CA -ErrorAction SilentlyContinue | Out-Null
  & certreq.exe -user -accept $certificatePath | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw 'Windows could not bind the device certificate to the TPM key.'
  }
  & certreq.exe -user -accept $localAgentCertificatePath | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw 'Windows could not bind the local-agent HTTPS certificate to the TPM key.'
  }

  $serial = ([string]$issued.device.certificateSerial -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
  $installed = Get-ChildItem Cert:\CurrentUser\My |
    Where-Object {
      (($_.SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -eq $serial) -and
      $_.HasPrivateKey
    } |
    Select-Object -First 1
  if (-not $installed) {
    throw 'The installed trusted-device certificate with its private key was not found.'
  }
  $localAgentSerial = ([string]$issued.localAgentCertificateSerial -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
  $installedLocalAgentCertificate = Get-ChildItem Cert:\CurrentUser\My |
    Where-Object {
      (($_.SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -eq $localAgentSerial) -and
      $_.HasPrivateKey
    } |
    Select-Object -First 1
  if (-not $installedLocalAgentCertificate) {
    throw 'The installed local-agent HTTPS certificate with its private key was not found.'
  }
  $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($installed)
  try {
    $challengeBytes = [Convert]::FromBase64String([string]$issued.challenge)
    $signature = $rsa.SignData(
      $challengeBytes,
      [Security.Cryptography.HashAlgorithmName]::SHA256,
      [Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
  } finally {
    $rsa.Dispose()
  }

  $activated = Invoke-PamApi -Path "/admin/trusted-devices/$($DeviceId.ToString())/activate" -Body @{
    challenge = [string]$issued.challenge
    signature = [Convert]::ToBase64String($signature)
  }
  $deviceMtlsUri = [UriBuilder]::new([Uri]$ApiUrl)
  $deviceMtlsUri.Port = 3545
  $deviceMtlsUri.Path = '/device-auth/start'
  $deviceMtlsUri.Query = ''
  $deviceMtlsUri.Fragment = ''
  & (Join-Path $PSScriptRoot 'install-trusted-workstation-agent.ps1') `
    -DeviceMtlsUrl $deviceMtlsUri.Uri.AbsoluteUri `
    -CertificateThumbprint ([string]$installed.Thumbprint) `
    -ServerCertificateThumbprint ([string]$installedLocalAgentCertificate.Thumbprint)
  Write-Output "Trusted workstation activated: $($activated.name)"
  Write-Output "Device ID: $($activated.id)"
  Write-Output "Certificate serial: $($activated.certificateSerial)"
} finally {
  if (Test-Path -LiteralPath $temporaryDirectory) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force -ErrorAction SilentlyContinue
  }
}
