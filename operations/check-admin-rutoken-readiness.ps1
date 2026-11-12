[CmdletBinding()]
param(
  [string]$AdminUsername = 'admin1',
  [string]$BackendEnvironmentPath
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($BackendEnvironmentPath)) {
  $BackendEnvironmentPath = Join-Path $PSScriptRoot '..\backend\.env'
}

$environmentFile = [System.IO.Path]::GetFullPath($BackendEnvironmentPath)
$configuration = @{}
if (Test-Path -LiteralPath $environmentFile -PathType Leaf) {
  foreach ($line in [System.IO.File]::ReadAllLines($environmentFile)) {
    if ($line -match '^([^#=]+)=(.*)$') {
      $configuration[$matches[1].Trim()] = $matches[2].Trim()
    }
  }
}

$allowedSerials = @(
  ($configuration['ADMIN_HARDWARE_CERTIFICATE_SERIALS'] -split ',') |
    ForEach-Object { ($_ -replace '[^A-Fa-f0-9]', '').ToUpperInvariant() } |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
)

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

$certificates = @(Get-ChildItem -Path Cert:\CurrentUser\My | Where-Object {
  (Get-PamUserSanIdentity $_) -eq $AdminUsername.ToLowerInvariant()
})

function Get-CertificateKeyStorageInfo {
  param(
    [Parameter(Mandatory = $true)]
    [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
  )

  $providerName = $null
  $containerName = $null
  $hardwareDevice = $null
  $removable = $null
  $exportable = $null
  $diagnostic = $null
  $rsa = $null

  try {
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)

    if ($rsa -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
      $container = $rsa.CspKeyContainerInfo
      $providerName = $container.ProviderName
      $containerName = $container.KeyContainerName
      $hardwareDevice = $container.HardwareDevice
      $removable = $container.Removable
      $exportable = $container.Exportable
    } elseif ($rsa -is [System.Security.Cryptography.RSACng]) {
      $providerName = $rsa.Key.Provider.Provider
      $containerName = $rsa.Key.KeyName
      $hardwareDevice = $providerName -match 'Rutoken|Aktiv'
      $removable = $hardwareDevice
      try {
        $exportable = ($rsa.Key.ExportPolicy -band [System.Security.Cryptography.CngExportPolicies]::AllowExport) -ne 0
      } catch {
        $exportable = $null
      }
    } elseif ($null -eq $rsa) {
      $diagnostic = 'An RSA private key was not made available by Windows.'
    } else {
      $providerName = $rsa.GetType().FullName
      $diagnostic = 'The provider type is not recognized by this readiness check.'
    }
  } catch {
    $diagnostic = $_.Exception.Message
  } finally {
    if ($null -ne $rsa) {
      $rsa.Dispose()
    }
  }

  [pscustomobject]@{
    Thumbprint = $Certificate.Thumbprint
    Provider = $providerName
    Container = $containerName
    HardwareBacked = $hardwareDevice
    Removable = $removable
    Exportable = $exportable
    KeyDiagnostic = $diagnostic
  }
}

$devices = @()
try {
  $devices = @(Get-CimInstance Win32_PnPEntity | Where-Object {
    $_.Name -match 'Rutoken|Aktiv'
  })
} catch {
  Write-Warning 'PnP device enumeration is unavailable. Certificate and allowlist checks will continue.'
}

[pscustomobject]@{
  HardwarePolicyRequired = $configuration['ADMIN_HARDWARE_CERTIFICATE_REQUIRED'] -eq 'true'
  ProtectedUsername = $configuration['ADMIN_HARDWARE_USERNAME']
  AllowedSerialCount = $allowedSerials.Count
  RutokenDevicePresent = $devices.Count -gt 0
  MatchingCertificateCount = $certificates.Count
} | Format-List

$certificates | Select-Object Subject, Thumbprint, SerialNumber, NotAfter, HasPrivateKey,
  @{ Name = 'Allowlisted'; Expression = {
    $serial = ($_.SerialNumber -replace '[^A-Fa-f0-9]', '').ToUpperInvariant()
    $allowedSerials -contains $serial
  } } | Format-Table -AutoSize

$keyStorage = @($certificates | ForEach-Object {
  Get-CertificateKeyStorageInfo -Certificate $_
})

if ($keyStorage.Count -gt 0) {
  $keyStorage | Format-List
}

if ($devices.Count -gt 0) {
  $devices | Select-Object Name, Status, DeviceID | Format-Table -AutoSize
}

if ($configuration['ADMIN_HARDWARE_CERTIFICATE_REQUIRED'] -eq 'true') {
  $usable = @($certificates | Where-Object {
    $serial = ($_.SerialNumber -replace '[^A-Fa-f0-9]', '').ToUpperInvariant()
    $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) -and $allowedSerials -contains $serial
  })

  if ($allowedSerials.Count -eq 0 -or $usable.Count -eq 0) {
    throw 'Hardware administrator policy is enabled, but no usable allowlisted admin certificate is currently available.'
  }

  $hardwareKey = @($keyStorage | Where-Object {
    $_.HardwareBacked -eq $true -or
      $_.Provider -match 'Rutoken|Aktiv|Smart Card'
  })

  if ($hardwareKey.Count -eq 0) {
    $providers = @(
      $keyStorage |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_.Provider) } |
        Select-Object -ExpandProperty Provider -Unique
    )
    $providerSummary = if ($providers.Count -gt 0) {
      $providers -join ', '
    } else {
      'not reported by Windows'
    }

    throw "The allowlisted certificate is not bound to a Rutoken/Aktiv or Smart Card provider. Current provider: $providerSummary. Importing a software PFX into Rutoken Manager is not sufficient for browser mTLS; create the private key in a compatible token CSP/KSP container and issue the certificate for that key."
  }
}

Write-Host 'Rutoken administrator readiness check completed.'
