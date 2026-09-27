[CmdletBinding()]
param(
  [string]$ApiUrl = 'https://localhost:3000',
  [string]$StationCertificateSubject = 'CN=pam-enrollment-station-01',
  [ValidateSet('LocalMachine', 'CurrentUser')]
  [string]$StationCertificateStore = 'LocalMachine',
  [string]$ProviderName = 'Aktiv ruToken CSP v1.0',
  [Parameter(Mandatory=$true)]
  [ValidatePattern('^[A-Za-z0-9._:-]{3,128}$')]
  [string]$DeviceSerial
)

$minimumPowerShellMajorVersion = 7
if ($PSVersionTable.PSVersion.Major -lt $minimumPowerShellMajorVersion) {
  $modernPowerShell = Get-Command pwsh.exe -ErrorAction SilentlyContinue
  if ($null -eq $modernPowerShell) {
    throw 'Enrollment Agent requires PowerShell 7 or newer. Install PowerShell 7 and run the same command again; Windows PowerShell 5.1 cannot create a PKCS#10 request with the existing Rutoken CSP key safely.'
  }

  $relayArguments = @(
    '-NoLogo',
    '-NoProfile',
    '-ExecutionPolicy', 'Bypass',
    '-File', $PSCommandPath,
    '-ApiUrl', $ApiUrl,
    '-StationCertificateSubject', $StationCertificateSubject,
    '-StationCertificateStore', $StationCertificateStore,
    '-ProviderName', $ProviderName,
    '-DeviceSerial', $DeviceSerial
  )
  & $modernPowerShell.Source @relayArguments
  if ($LASTEXITCODE -ne 0) {
    throw "PowerShell 7 Enrollment Agent failed with exit code $LASTEXITCODE."
  }
  return
}

$ErrorActionPreference = 'Stop'
$temporaryDirectory = Join-Path $env:TEMP "pam-token-enrollment-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $temporaryDirectory -Force | Out-Null
$hardwareKey = $null
$containerName = $null
$installedThumbprint = $null
$registrationCompleted = $false
$adapterManufacturer = 'Aktiv'
$adapterModel = 'Rutoken Lite'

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

function Get-StationCertificate {
  param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('LocalMachine', 'CurrentUser')]
    [string]$StoreLocation,
    [Parameter(Mandatory=$true)]
    [string]$Subject
  )

  $location = if ($StoreLocation -eq 'LocalMachine') {
    [Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine
  } else {
    [Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
  }
  $store = [Security.Cryptography.X509Certificates.X509Store]::new(
    [Security.Cryptography.X509Certificates.StoreName]::My,
    $location
  )
  try {
    # IncludeArchived is intentional: the station certificate can be hidden
    # from browser client-certificate choosers while remaining available to
    # this explicitly configured local Enrollment Agent.
    $store.Open(
      [Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor
      [Security.Cryptography.X509Certificates.OpenFlags]::IncludeArchived
    )
    return @($store.Certificates | Where-Object {
      $_.Subject -eq $Subject -and
      $_.HasPrivateKey -and
      $_.NotAfter -gt (Get-Date)
    } | Sort-Object NotAfter -Descending)[0]
  } finally {
    $store.Close()
  }
}

try {
  $stationStorePath = "Cert:\$StationCertificateStore\My"
  $script:stationCertificate = Get-StationCertificate `
    -StoreLocation $StationCertificateStore `
    -Subject $StationCertificateSubject
  if ($null -eq $script:stationCertificate) {
    throw "Active Enrollment Station certificate '$StationCertificateSubject' was not found in $stationStorePath."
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
  $certificatePath = Join-Path $temporaryDirectory 'token-cert.pem'
  $chainDirectory = Join-Path $temporaryDirectory 'chain'
  New-Item -ItemType Directory -Path $chainDirectory -Force | Out-Null
  # Create the key and PKCS#10 request through the same CSP object. This avoids
  # certreq reopening a legacy CSP container and failing with STATUS_NOT_FOUND.
  $containerName = "pam-$($job.username)-$([guid]::NewGuid().ToString('N'))"
  $cspParameters = [Security.Cryptography.CspParameters]::new(
    1,
    $ProviderName,
    $containerName
  )
  $cspParameters.KeyNumber = [int][Security.Cryptography.KeyNumber]::Exchange
  $cspParameters.Flags = [Security.Cryptography.CspProviderFlags]::UseNonExportableKey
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

  $certificateRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
    "CN=$($job.username)",
    $hardwareKey,
    [Security.Cryptography.HashAlgorithmName]::SHA256,
    [Security.Cryptography.RSASignaturePadding]::Pkcs1
  )
  $certificateRequest.CertificateExtensions.Add(
    [Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
      [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,
      $true
    )
  )
  $enhancedKeyUsages = [Security.Cryptography.OidCollection]::new()
  [void]$enhancedKeyUsages.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.2'))
  $certificateRequest.CertificateExtensions.Add(
    [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new(
      $enhancedKeyUsages,
      $false
    )
  )
  $csrBytes = $certificateRequest.CreateSigningRequest()
  $csrBody = [Convert]::ToBase64String(
    $csrBytes,
    [Base64FormattingOptions]::InsertLineBreaks
  )
  $csrPem = "-----BEGIN CERTIFICATE REQUEST-----`r`n$csrBody`r`n-----END CERTIFICATE REQUEST-----`r`n"
  $issued = Invoke-StationApi -Method POST -Path "/enrollment-station/jobs/$($job.id)/csr" -Body @{
    manufacturer = $adapterManufacturer
    model = $adapterModel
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
  $publicCertificate = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem(
    [string]$issued.certificate
  )
  $boundCertificate = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey(
    $publicCertificate,
    $hardwareKey
  )
  $boundCertificate.FriendlyName = "$($job.username) PAM hardware token"
  $store = [Security.Cryptography.X509Certificates.X509Store]::new(
    [Security.Cryptography.X509Certificates.StoreName]::My,
    [Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
  )
  try {
    $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    $store.Add($boundCertificate)
  } finally {
    $store.Close()
  }
  $installedThumbprint = $boundCertificate.Thumbprint
  $boundCertificate.Dispose()
  $publicCertificate.Dispose()
  $installed = Get-ChildItem Cert:\CurrentUser\My | Where-Object Thumbprint -eq $installedThumbprint | Select-Object -First 1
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
  $registrationCompleted = $true
  Write-Output "Token registration completed with state: $($completed.status)"
  Write-Output 'The token is FIRST_USE_PENDING until its owner completes the first mTLS login.'
  Write-Output 'No PIN or private key was sent to the backend or written to the project.'
} finally {
  if ($null -ne $hardwareKey) {
    $hardwareKey.Dispose()
  }
  if (-not $registrationCompleted -and $null -ne $installedThumbprint) {
    $failedCertificate = Get-ChildItem Cert:\CurrentUser\My |
      Where-Object Thumbprint -eq $installedThumbprint |
      Select-Object -First 1
    if ($null -ne $failedCertificate) {
      $failedStore = [Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
      try {
        $failedStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $failedStore.Remove($failedCertificate)
      } finally {
        $failedStore.Close()
      }
    }
  }
  if (-not $registrationCompleted -and -not [string]::IsNullOrWhiteSpace($containerName)) {
    & certutil.exe -user -csp $ProviderName -delkey $containerName 2>$null | Out-Null
  }
  if (Test-Path -LiteralPath $temporaryDirectory) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force
  }
}
