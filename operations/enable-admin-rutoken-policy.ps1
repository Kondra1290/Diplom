[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[A-Fa-f0-9 ]{40}$')]
  [string]$CertificateThumbprint,

  [string]$AdminUsername = 'admin1',

  [string]$BackendEnvironmentPath,

  [switch]$ConfirmPrivateKeyIsOnRutoken
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($BackendEnvironmentPath)) {
  $BackendEnvironmentPath = Join-Path $PSScriptRoot '..\backend\.env'
}

if (-not $ConfirmPrivateKeyIsOnRutoken) {
  throw 'Run this command only after verifying that the selected certificate private key is stored in the Rutoken container. Pass -ConfirmPrivateKeyIsOnRutoken to confirm.'
}

$normalizedThumbprint = ($CertificateThumbprint -replace '\s', '').ToUpperInvariant()
$certificate = Get-ChildItem -Path Cert:\CurrentUser\My | Where-Object {
  ($_.Thumbprint -replace '\s', '').ToUpperInvariant() -eq $normalizedThumbprint
} | Select-Object -First 1

if ($null -eq $certificate) {
  throw "Certificate $normalizedThumbprint was not found in Cert:\CurrentUser\My. Insert Rutoken and install its public certificate first."
}

function Get-PamUserSanIdentity($candidate) {
  $san = $candidate.Extensions |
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

if ((Get-PamUserSanIdentity $certificate) -ne $AdminUsername.ToLowerInvariant()) {
  throw "The selected certificate does not contain the required URI SAN urn:pam:user:$AdminUsername."
}

if (-not $certificate.HasPrivateKey) {
  throw 'The selected certificate is not associated with an available private key. Insert Rutoken and verify the CryptoPro container.'
}

function Get-PrivateKeyStorageInfo {
  param(
    [Parameter(Mandatory = $true)]
    [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
  )

  $rsa = $null
  try {
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    if ($null -eq $rsa) {
      throw 'Windows did not make the RSA private key available.'
    }

    if ($rsa -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
      $container = $rsa.CspKeyContainerInfo
      return [pscustomobject]@{
        Provider = $container.ProviderName
        Container = $container.KeyContainerName
        HardwareBacked = $container.HardwareDevice -or $container.Removable -or
          $container.ProviderName -match 'Rutoken|Aktiv|Smart Card'
      }
    }

    if ($rsa -is [System.Security.Cryptography.RSACng]) {
      $provider = $rsa.Key.Provider.Provider
      return [pscustomobject]@{
        Provider = $provider
        Container = $rsa.Key.KeyName
        HardwareBacked = $provider -match 'Rutoken|Aktiv|Smart Card'
      }
    }

    return [pscustomobject]@{
      Provider = $rsa.GetType().FullName
      Container = $null
      HardwareBacked = $false
    }
  } finally {
    if ($null -ne $rsa) {
      $rsa.Dispose()
    }
  }
}

$keyStorage = Get-PrivateKeyStorageInfo -Certificate $certificate
if (-not $keyStorage.HardwareBacked) {
  throw "The selected certificate is bound to the software provider '$($keyStorage.Provider)' (container '$($keyStorage.Container)'). Install the certificate from Rutoken into the Windows certificate store so that its private key is bound to a Rutoken/Aktiv or Smart Card provider."
}

if ($certificate.NotAfter -le (Get-Date)) {
  throw 'The selected certificate has expired.'
}

$environmentFile = [System.IO.Path]::GetFullPath($BackendEnvironmentPath)
if (-not (Test-Path -LiteralPath $environmentFile -PathType Leaf)) {
  throw "Backend environment file not found: $environmentFile"
}

$backupPath = "$environmentFile.backup-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
Copy-Item -LiteralPath $environmentFile -Destination $backupPath

$lines = [System.Collections.Generic.List[string]]::new()
foreach ($line in [System.IO.File]::ReadAllLines($environmentFile)) {
  $lines.Add($line)
}

function Set-EnvironmentValue {
  param(
    # Do not mark the collection as Mandatory: PowerShell 5.1 treats a
    # List[string] containing blank .env lines as an "empty string"
    # mandatory-parameter value and rejects it before entering the function.
    [System.Collections.Generic.List[string]]$TargetLines,
    [Parameter(Mandatory = $true)]
    [string]$Name,
    [Parameter(Mandatory = $true)]
    [AllowEmptyString()]
    [string]$Value
  )

  if ($null -eq $TargetLines) {
    throw 'The environment line collection was not initialized.'
  }

  $replacement = "$Name=$Value"
  for ($index = 0; $index -lt $TargetLines.Count; $index += 1) {
    if ($TargetLines[$index] -match "^$([regex]::Escape($Name))=") {
      $TargetLines[$index] = $replacement
      return
    }
  }

  $TargetLines.Add($replacement)
}

$serialNumber = ($certificate.SerialNumber -replace '[^A-Fa-f0-9]', '').ToUpperInvariant()
if ([string]::IsNullOrWhiteSpace($serialNumber)) {
  throw 'The selected certificate does not contain a usable serial number.'
}

Set-EnvironmentValue -TargetLines $lines -Name 'ADMIN_HARDWARE_CERTIFICATE_REQUIRED' -Value 'true'
Set-EnvironmentValue -TargetLines $lines -Name 'ADMIN_HARDWARE_USERNAME' -Value $AdminUsername
Set-EnvironmentValue -TargetLines $lines -Name 'ADMIN_HARDWARE_CERTIFICATE_SERIALS' -Value $serialNumber

[System.IO.File]::WriteAllLines($environmentFile, $lines, [System.Text.UTF8Encoding]::new($false))

Write-Host "Hardware administrator policy enabled for $AdminUsername."
Write-Host "Allowed certificate serial: $serialNumber"
Write-Host "Private-key provider: $($keyStorage.Provider)"
Write-Host "Environment backup: $backupPath"
Write-Host 'Restart backend, verify login with Rutoken inserted, and only then revoke the previous software admin1 certificate.'
