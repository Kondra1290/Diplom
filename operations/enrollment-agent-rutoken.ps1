[CmdletBinding()]
param(
  [string]$ApiUrl = 'https://localhost:3000',
  [string]$StationCertificateSubject = 'CN=pam-enrollment-station-01',
  [string]$ProviderName = 'Aktiv ruToken CSP v1.0',
  [string]$Manufacturer = 'Aktiv',
  [string]$Model = 'Rutoken Lite',
  [Parameter(Mandatory=$true)]
  [ValidatePattern('^[A-Za-z0-9._:-]{3,128}$')]
  [string]$DeviceSerial
)

$ErrorActionPreference = 'Stop'
$temporaryDirectory = Join-Path $env:TEMP "pam-token-enrollment-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $temporaryDirectory -Force | Out-Null

function Invoke-StationApi {
  param(
    [Parameter(Mandatory=$true)][ValidateSet('GET','POST')][string]$Method,
    [Parameter(Mandatory=$true)][string]$Path,
    [object]$Body
  )
  $parameters = @{
    Method = $Method
    Uri = "$($ApiUrl.TrimEnd('/'))$Path"
    Certificate = $script:stationCertificate
    Headers = @{ Accept = 'application/json' }
  }
  if ($null -ne $Body) {
    $parameters.ContentType = 'application/json'
    $parameters.Body = $Body | ConvertTo-Json -Depth 8 -Compress
  }
  try {
    return Invoke-RestMethod @parameters
  } catch {
    $statusCode = if ($null -ne $_.Exception.Response) {
      [int]$_.Exception.Response.StatusCode
    } else {
      0
    }
    if ($statusCode -eq 401) {
      throw 'Enrollment Station certificate was rejected. Register its exact serial as an active station in the Hardware tokens section of the admin console.'
    }
    throw
  }
}

function Get-ProviderContainers {
  $lines = @(& certutil.exe -user -csp $ProviderName -key 2>&1)
  if ($LASTEXITCODE -ne 0) { throw "Cannot enumerate containers for $ProviderName." }
  $result = [Collections.Generic.List[string]]::new()
  for ($index = 0; $index -lt ($lines.Count - 1); $index++) {
    $match = [regex]::Match([string]$lines[$index], '^\s{2}(\S.*?)(?:\s+\[.*\])?\s*$')
    if ($match.Success -and [string]$lines[$index + 1] -match '^\s{2}RSA\s*$') {
      $result.Add($match.Groups[1].Value.Trim())
    }
  }
  return @($result | Select-Object -Unique)
}

try {
  $script:stationCertificate = Get-ChildItem Cert:\CurrentUser\My |
    Where-Object { $_.Subject -eq $StationCertificateSubject -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) } |
    Sort-Object NotAfter -Descending |
    Select-Object -First 1
  if ($null -eq $script:stationCertificate) {
    throw "Active Enrollment Station certificate '$StationCertificateSubject' was not found in Cert:\CurrentUser\My."
  }
  $providerList = (& certutil.exe -csplist 2>&1 | Out-String)
  if ($LASTEXITCODE -ne 0 -or $providerList -notmatch [regex]::Escape($ProviderName)) {
    throw "Cryptographic provider '$ProviderName' is not installed."
  }
  $job = Invoke-StationApi -Method GET -Path '/enrollment-station/jobs/next'
  if ($null -eq $job -or [string]::IsNullOrWhiteSpace([string]$job.id)) {
    Write-Output 'No approved token enrollment job is assigned to this station.'
    return
  }
  Write-Output "Enrollment job: $($job.id)"
  Write-Output "Target user: $($job.username)"
  Write-Output 'Rutoken will request its PIN while creating a new non-exportable key container.'
  $rutokenControlCenter = @(Get-Process -Name 'rtcontrolcenter' -ErrorAction SilentlyContinue)
  if ($rutokenControlCenter.Count -gt 0) {
    throw 'Close Rutoken Control Center before enrollment. It can hold the token and prevent the CSP from creating a key container.'
  }
  $infPath = Join-Path $temporaryDirectory 'token.inf'
  $csrPath = Join-Path $temporaryDirectory 'token.csr'
  $certificatePath = Join-Path $temporaryDirectory 'token-cert.pem'
  $chainDirectory = Join-Path $temporaryDirectory 'chain'
  New-Item -ItemType Directory -Path $chainDirectory -Force | Out-Null
  # certreq can ask some legacy CSPs to generate an anonymous temporary
  # container and then lose that container before PKCS#10 is built
  # (STATUS_NOT_FOUND). Create the non-exportable hardware key explicitly and
  # tell certreq to use this exact container instead.
  $containerName = "pam-$($job.username)-$([guid]::NewGuid().ToString('N'))"
  $cspParameters = [Security.Cryptography.CspParameters]::new(
    1,
    $ProviderName,
    $containerName
  )
  $cspParameters.KeyNumber = [int][Security.Cryptography.KeyNumber]::Exchange
  $cspParameters.Flags = [Security.Cryptography.CspProviderFlags]::UseNonExportableKey
  $hardwareKey = $null
  try {
    $hardwareKey = [Security.Cryptography.RSACryptoServiceProvider]::new(
      2048,
      $cspParameters
    )
    $hardwareKey.PersistKeyInCsp = $true
    if (
      $hardwareKey.CspKeyContainerInfo.ProviderName -ne $ProviderName -or
      $hardwareKey.CspKeyContainerInfo.KeyContainerName -ne $containerName -or
      -not (
        $hardwareKey.CspKeyContainerInfo.HardwareDevice -or
        $hardwareKey.CspKeyContainerInfo.Removable
      )
    ) {
      throw 'The generated key is not backed by the selected Rutoken CSP.'
    }
  } finally {
    if ($null -ne $hardwareKey) { $hardwareKey.Dispose() }
  }
  $inf = @"
[Version]
Signature="`$Windows NT`$"

[NewRequest]
Subject = "CN=$($job.username)"
HashAlgorithm = sha256
KeySpec = 1
KeyUsage = 0xa0
MachineKeySet = FALSE
ProviderName = "$ProviderName"
ProviderType = 1
KeyContainer = "$containerName"
RequestType = PKCS10
SMIME = FALSE
UseExistingKeySet = TRUE
FriendlyName = "$($job.username) PAM hardware token"

[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.2
"@
  [IO.File]::WriteAllText($infPath, $inf, [Text.UTF8Encoding]::new($false))
  & certreq.exe -user -new $infPath $csrPath
  $certreqExitCode = $LASTEXITCODE
  if ($certreqExitCode -ne 0) {
    & certutil.exe -user -csp $ProviderName -delkey $containerName | Out-Null
    throw 'Rutoken CSR creation failed. The explicitly created hardware container was removed. No software-key fallback was used.'
  }
  $csrPem = Get-Content -LiteralPath $csrPath -Raw
  $issued = Invoke-StationApi -Method POST -Path "/enrollment-station/jobs/$($job.id)/csr" -Body @{
    manufacturer = $Manufacturer
    model = $Model
    deviceSerial = $DeviceSerial.Trim()
    providerName = $ProviderName
    containerId = $containerName
    assuranceLevel = 'REMOVABLE_KEY_CONTAINER'
    csrPem = $csrPem
  }
  [IO.File]::WriteAllText($certificatePath, [string]$issued.certificate, [Text.UTF8Encoding]::new($false))
  $chainMatches = [regex]::Matches(
    [string]$issued.certificateChain,
    '-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----'
  )
  foreach ($chainMatch in $chainMatches) {
    $chainPath = Join-Path $chainDirectory "$([guid]::NewGuid()).pem"
    [IO.File]::WriteAllText($chainPath, $chainMatch.Value, [Text.UTF8Encoding]::new($false))
    $chainCertificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($chainPath)
    if ($chainCertificate.Subject -eq $chainCertificate.Issuer) {
      $trustedRoot = Get-ChildItem Cert:\CurrentUser\Root |
        Where-Object Thumbprint -eq $chainCertificate.Thumbprint |
        Select-Object -First 1
      if ($null -eq $trustedRoot) {
        throw "The project root CA is not trusted in Cert:\CurrentUser\Root: $($chainCertificate.Subject)"
      }
    } else {
      $knownIntermediate = Get-ChildItem Cert:\CurrentUser\CA |
        Where-Object Thumbprint -eq $chainCertificate.Thumbprint |
        Select-Object -First 1
      if ($null -eq $knownIntermediate) {
        Import-Certificate -FilePath $chainPath -CertStoreLocation Cert:\CurrentUser\CA | Out-Null
      }
    }
  }
  & certreq.exe -user -accept $certificatePath
  if ($LASTEXITCODE -ne 0) { throw 'Windows failed to install the issued certificate into the Rutoken container.' }
  $publicCertificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certificatePath)
  $installed = Get-ChildItem Cert:\CurrentUser\My | Where-Object Thumbprint -eq $publicCertificate.Thumbprint | Select-Object -First 1
  if ($null -eq $installed -or -not $installed.HasPrivateKey) {
    throw 'Issued certificate is not bound to the Rutoken private key.'
  }
  $rsa = $null
  try {
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($installed)
    if ($null -eq $rsa) { throw 'Rutoken private key is unavailable for proof-of-possession.' }
    $challenge = [Convert]::FromBase64String([string]$issued.challenge)
    $signature = $rsa.SignData(
      $challenge,
      [Security.Cryptography.HashAlgorithmName]::SHA256,
      [Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
  } finally {
    if ($null -ne $rsa) { $rsa.Dispose() }
  }
  $completed = Invoke-StationApi -Method POST -Path "/enrollment-station/jobs/$($job.id)/proof" -Body @{
    challenge = [string]$issued.challenge
    signature = [Convert]::ToBase64String($signature)
  }
  Write-Output "Token registration completed with state: $($completed.status)"
  Write-Output 'The token is FIRST_USE_PENDING until its owner completes the first mTLS login.'
  Write-Output 'No PIN or private key was sent to the backend or written to the project.'
} finally {
  if (Test-Path -LiteralPath $temporaryDirectory) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force
  }
}
