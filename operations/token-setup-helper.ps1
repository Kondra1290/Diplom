[CmdletBinding()]
param(
  [string]$ApiUrl = 'https://localhost:3543',
  [string]$ProviderName = 'Aktiv ruToken CSP v1.0',
  [ValidateLength(1, 512)]
  [string]$ContainerId
)

$minimumPowerShellMajorVersion = 7
if ($PSVersionTable.PSVersion.Major -lt $minimumPowerShellMajorVersion) {
  $modernPowerShell = Get-Command pwsh.exe -ErrorAction SilentlyContinue
  if ($null -eq $modernPowerShell) {
    throw 'Для помощника настройки аппаратного токена требуется PowerShell 7 или новее.'
  }
  $relayArguments = @('-NoLogo', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-ApiUrl', $ApiUrl, '-ProviderName', $ProviderName)
  if (-not [string]::IsNullOrWhiteSpace($ContainerId)) { $relayArguments += @('-ContainerId', $ContainerId) }
  & $modernPowerShell.Source @relayArguments
  if ($LASTEXITCODE -ne 0) { throw "Помощник настройки аппаратного токена завершился с кодом $LASTEXITCODE." }
  return
}

$ErrorActionPreference = 'Stop'
$hardwareKey = $null
$publicCertificate = $null
$boundCertificate = $null
$chainCertificates = [System.Collections.Generic.List[Security.Cryptography.X509Certificates.X509Certificate2]]::new()
$installedIntermediateThumbprints = [System.Collections.Generic.List[string]]::new()
$setupCompleted = $false

function Invoke-SetupApi {
  param(
    [Parameter(Mandatory=$true)][string]$Path,
    [Parameter(Mandatory=$true)][hashtable]$Body,
    [switch]$IgnoreNotFound
  )
  try {
    return Invoke-RestMethod -Method POST -Uri "$($ApiUrl.TrimEnd('/'))$Path" `
      -ContentType 'application/json' -Headers @{ Accept = 'application/json' } `
      -Body ($Body | ConvertTo-Json -Depth 6 -Compress)
  } catch {
    $statusCode = if ($null -ne $_.Exception.Response) {
      [int]$_.Exception.Response.StatusCode
    } else { 0 }
    if ($IgnoreNotFound -and $statusCode -eq 404) { return $null }
    $responseBody = $_.ErrorDetails.Message
    if ($responseBody) { throw "PAM rejected token setup: $responseBody" }
    throw
  }
}

function Open-HardwareContainer {
  param([Parameter(Mandatory=$true)][string]$Name)
  $parameters = [Security.Cryptography.CspParameters]::new(1, $ProviderName, $Name)
  $parameters.KeyNumber = [int][Security.Cryptography.KeyNumber]::Exchange
  $parameters.Flags = [Security.Cryptography.CspProviderFlags]::UseExistingKey
  $key = [Security.Cryptography.RSACryptoServiceProvider]::new($parameters)
  if (-not ($key.CspKeyContainerInfo.HardwareDevice -or $key.CspKeyContainerInfo.Removable)) {
    $key.Dispose()
    throw "Container '$Name' is not backed by a removable or hardware device."
  }
  return $key
}

function Get-PublicKeyFingerprint {
  param([Parameter(Mandatory=$true)][Security.Cryptography.RSA]$Key)
  return [Convert]::ToBase64String(
    [Security.Cryptography.SHA256]::HashData($Key.ExportSubjectPublicKeyInfo())
  ).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

try {
  $providerList = (& certutil.exe -csplist 2>&1 | Out-String)
  # certutil can return NTE_DEVICE_NOT_READY for an unrelated Windows provider
  # while still listing the requested third-party CSP correctly.
  if ($providerList -notmatch [regex]::Escape($ProviderName)) {
    throw "Cryptographic provider '$ProviderName' is not installed."
  }

  $challengeResponse = $null
  $publicKeyFingerprint = $null
  if (-not [string]::IsNullOrWhiteSpace($ContainerId)) {
    $hardwareKey = Open-HardwareContainer -Name $ContainerId
    $publicKeyFingerprint = Get-PublicKeyFingerprint -Key $hardwareKey
    $challengeResponse = Invoke-SetupApi -Path '/token-setup/challenge' -Body @{
      publicKeyFingerprint = $publicKeyFingerprint
    }
  } else {
    $containerOutput = (& certutil.exe -user -key -csp $ProviderName 2>&1 | Out-String)
    if ($LASTEXITCODE -ne 0) { throw 'Could not enumerate token key containers.' }
    $containerMatches = [regex]::Matches(
      $containerOutput,
      '(?m)^\s{2}(?<name>[^\r\n\[]+?)(?:\s+\[[^\r\n]*\])?\r?\n\s{2}RSA\s*$'
    )
    $registeredContainers = [System.Collections.Generic.List[object]]::new()
    foreach ($containerMatch in $containerMatches) {
      $candidateKey = $null
      try {
        $candidateName = $containerMatch.Groups['name'].Value.Trim()
        $candidateKey = Open-HardwareContainer -Name $candidateName
      } catch {
        continue
      }
      try {
        $candidateFingerprint = Get-PublicKeyFingerprint -Key $candidateKey
        $candidateChallenge = Invoke-SetupApi -Path '/token-setup/challenge' -Body @{
          publicKeyFingerprint = $candidateFingerprint
        } -IgnoreNotFound
        if ($null -ne $candidateChallenge) {
          $registeredContainers.Add([pscustomobject]@{
            ContainerId = $candidateName
            Key = $candidateKey
            Fingerprint = $candidateFingerprint
            Challenge = $candidateChallenge
          })
          $candidateKey = $null
        }
      } finally {
        if ($null -ne $candidateKey) { $candidateKey.Dispose() }
      }
    }
    if ($registeredContainers.Count -eq 0) {
      throw 'No connected hardware container is registered in PAM. Insert the assigned token and try again.'
    }
    if ($registeredContainers.Count -gt 1) {
      foreach ($registeredContainer in $registeredContainers) { $registeredContainer.Key.Dispose() }
      throw 'More than one registered PAM token is connected. Leave only the token being configured and try again.'
    }
    $ContainerId = $registeredContainers[0].ContainerId
    $hardwareKey = $registeredContainers[0].Key
    $publicKeyFingerprint = $registeredContainers[0].Fingerprint
    $challengeResponse = $registeredContainers[0].Challenge
    Write-Output "Detected registered PAM token container: $ContainerId"
  }
  $challenge = [Convert]::FromBase64String([string]$challengeResponse.challenge)
  Write-Output 'The token middleware can now request the user PIN to prove possession of the private key.'
  $signature = $hardwareKey.SignData(
    $challenge,
    [Security.Cryptography.HashAlgorithmName]::SHA256,
    [Security.Cryptography.RSASignaturePadding]::Pkcs1
  )
  $issued = Invoke-SetupApi -Path "/token-setup/$($challengeResponse.setupId)/complete" -Body @{
    challenge = [string]$challengeResponse.challenge
    signature = [Convert]::ToBase64String($signature)
  }

  $publicCertificate = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem(
    [string]$issued.certificate
  )

  $chainMatches = [regex]::Matches(
    [string]$issued.certificateChain,
    '-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----'
  )
  foreach ($chainMatch in $chainMatches) {
    $chainCertificate = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem(
      $chainMatch.Value
    )
    $chainCertificates.Add($chainCertificate)
    if ($chainCertificate.Subject -eq $chainCertificate.Issuer) {
      $trustedRoot = Get-ChildItem Cert:\CurrentUser\Root |
        Where-Object Thumbprint -eq $chainCertificate.Thumbprint |
        Select-Object -First 1
      if ($null -eq $trustedRoot) {
        throw "The PAM root CA is not trusted in Cert:\CurrentUser\Root: $($chainCertificate.Subject)"
      }
      continue
    }

    $knownIntermediate = Get-ChildItem Cert:\CurrentUser\CA |
      Where-Object Thumbprint -eq $chainCertificate.Thumbprint |
      Select-Object -First 1
    if ($null -eq $knownIntermediate) {
      $intermediateStore = [Security.Cryptography.X509Certificates.X509Store]::new('CA', 'CurrentUser')
      try {
        $intermediateStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $intermediateStore.Add($chainCertificate)
        $installedIntermediateThumbprints.Add($chainCertificate.Thumbprint)
      } finally {
        $intermediateStore.Close()
      }
    }
  }

  $certificatePublicKeyFingerprint = [Convert]::ToBase64String(
    [Security.Cryptography.SHA256]::HashData($publicCertificate.PublicKey.ExportSubjectPublicKeyInfo())
  ).TrimEnd('=').Replace('+', '-').Replace('/', '_')
  if ($certificatePublicKeyFingerprint -ne $publicKeyFingerprint) {
    throw 'The certificate public key does not match the selected hardware container.'
  }

  $boundCertificate = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey(
    $publicCertificate,
    $hardwareKey
  )
  $boundCertificate.FriendlyName = 'PAM hardware token'
  $store = [Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
  try {
    $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    foreach ($existing in @($store.Certificates | Where-Object Thumbprint -eq $boundCertificate.Thumbprint)) {
      $store.Remove($existing)
    }
    $store.Add($boundCertificate)
  } finally {
    $store.Close()
  }

  $installed = Get-ChildItem Cert:\CurrentUser\My | Where-Object Thumbprint -eq $boundCertificate.Thumbprint | Select-Object -First 1
  if ($null -eq $installed -or -not $installed.HasPrivateKey) {
    throw 'The public certificate was installed but was not bound to the hardware private key.'
  }

  $certificateChain = [Security.Cryptography.X509Certificates.X509Chain]::new()
  try {
    $certificateChain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    if (-not $certificateChain.Build($installed)) {
      $chainErrors = ($certificateChain.ChainStatus | ForEach-Object StatusInformation) -join '; '
      throw "The installed PAM certificate chain is not valid: $chainErrors"
    }
  } finally {
    $certificateChain.Dispose()
  }

  $setupCompleted = $true
  Write-Output "PAM certificate installed for the current Windows user: $($installed.Thumbprint)"
  Write-Output 'The browser can now use this token for PAM mTLS authentication.'
} finally {
  if (-not $setupCompleted -and $installedIntermediateThumbprints.Count -gt 0) {
    $intermediateStore = [Security.Cryptography.X509Certificates.X509Store]::new('CA', 'CurrentUser')
    try {
      $intermediateStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
      foreach ($thumbprint in $installedIntermediateThumbprints) {
        foreach ($certificate in @($intermediateStore.Certificates | Where-Object Thumbprint -eq $thumbprint)) {
          $intermediateStore.Remove($certificate)
        }
      }
    } finally {
      $intermediateStore.Close()
    }
  }
  foreach ($chainCertificate in $chainCertificates) { $chainCertificate.Dispose() }
  if ($null -ne $boundCertificate) { $boundCertificate.Dispose() }
  if ($null -ne $publicCertificate) { $publicCertificate.Dispose() }
  if ($null -ne $hardwareKey) { $hardwareKey.Dispose() }
}
