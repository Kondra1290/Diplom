[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidatePattern('^[A-Fa-f0-9 ]{40}$')]
  [string]$CertificateThumbprint,

  [Parameter(Mandatory = $true)]
  [ValidateNotNullOrEmpty()]
  [string]$ContainerName,

  [string]$ProviderName = 'Aktiv ruToken CSP v1.0'
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$certificateDirectory = Join-Path $projectRoot 'backend\certs'
$normalizedThumbprint = ($CertificateThumbprint -replace '\s', '').ToUpperInvariant()
$certificate = Get-ChildItem -Path Cert:\CurrentUser\My | Where-Object {
  ($_.Thumbprint -replace '\s', '').ToUpperInvariant() -eq $normalizedThumbprint
} | Select-Object -First 1

if ($null -eq $certificate) {
  throw "Certificate $normalizedThumbprint was not found in Cert:\CurrentUser\My."
}

function Get-KeyBinding {
  param(
    [Parameter(Mandatory = $true)]
    [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
  )

  $rsa = $null
  try {
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey(
      $Certificate
    )
    if ($null -eq $rsa) {
      throw 'Windows did not expose the certificate private-key binding.'
    }

    if ($rsa -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
      $container = $rsa.CspKeyContainerInfo
      return [pscustomobject]@{
        Provider = $container.ProviderName
        ProviderType = $container.ProviderType
        Container = $container.KeyContainerName
        KeySpec = [int]$container.KeyNumber
        HardwareBacked = $container.HardwareDevice -or $container.Removable -or
          $container.ProviderName -match 'Rutoken|Aktiv|Smart Card'
      }
    }

    if ($rsa -is [System.Security.Cryptography.RSACng]) {
      $provider = $rsa.Key.Provider.Provider
      return [pscustomobject]@{
        Provider = $provider
        ProviderType = 0
        Container = $rsa.Key.KeyName
        KeySpec = 0
        HardwareBacked = $provider -match 'Rutoken|Aktiv|Smart Card'
      }
    }

    return [pscustomobject]@{
      Provider = $rsa.GetType().FullName
      ProviderType = 0
      Container = $null
      KeySpec = 0
      HardwareBacked = $false
    }
  } finally {
    if ($null -ne $rsa) {
      $rsa.Dispose()
    }
  }
}

function Write-ProviderPropertyFile {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Path,
    [Parameter(Mandatory = $true)]
    [string]$Provider,
    [Parameter(Mandatory = $true)]
    [string]$Container,
    [Parameter(Mandatory = $true)]
    [int]$ProviderType,
    [Parameter(Mandatory = $true)]
    [int]$KeySpec
  )

  $content = @"
[Properties]
2 = "{text}"
_continue_ = "Container=$Container&"
_continue_ = "Provider=$Provider&"
_continue_ = "ProviderType=$ProviderType&"
_continue_ = "Flags=0&"
_continue_ = "KeySpec=$KeySpec"
"@
  [System.IO.File]::WriteAllText(
    $Path,
    $content,
    [System.Text.Encoding]::Unicode
  )
}

if (-not ('CertificateKeyProviderBinding' -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

public static class CertificateKeyProviderBinding
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CRYPT_KEY_PROV_INFO
    {
        public IntPtr pwszContainerName;
        public IntPtr pwszProvName;
        public uint dwProvType;
        public uint dwFlags;
        public uint cProvParam;
        public IntPtr rgProvParam;
        public uint dwKeySpec;
    }

    [DllImport("Crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertSetCertificateContextProperty(
        IntPtr pCertContext,
        uint dwPropId,
        uint dwFlags,
        IntPtr pvData
    );

    public static void Set(
        X509Certificate2 certificate,
        string provider,
        string container,
        uint providerType,
        uint keySpec
    )
    {
        IntPtr providerPointer = IntPtr.Zero;
        IntPtr containerPointer = IntPtr.Zero;
        IntPtr infoPointer = IntPtr.Zero;
        try
        {
            providerPointer = Marshal.StringToHGlobalUni(provider);
            containerPointer = Marshal.StringToHGlobalUni(container);
            CRYPT_KEY_PROV_INFO info = new CRYPT_KEY_PROV_INFO
            {
                pwszContainerName = containerPointer,
                pwszProvName = providerPointer,
                dwProvType = providerType,
                dwFlags = 0,
                cProvParam = 0,
                rgProvParam = IntPtr.Zero,
                dwKeySpec = keySpec
            };
            infoPointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(CRYPT_KEY_PROV_INFO)));
            Marshal.StructureToPtr(info, infoPointer, false);

            // CERT_KEY_PROV_INFO_PROP_ID = 2.
            if (!CertSetCertificateContextProperty(certificate.Handle, 2, 0, infoPointer))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
        }
        finally
        {
            if (infoPointer != IntPtr.Zero) Marshal.FreeHGlobal(infoPointer);
            if (containerPointer != IntPtr.Zero) Marshal.FreeHGlobal(containerPointer);
            if (providerPointer != IntPtr.Zero) Marshal.FreeHGlobal(providerPointer);
        }
    }
}
'@
}

function Set-KeyProviderBinding {
  param(
    [Parameter(Mandatory = $true)]
    [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
    [Parameter(Mandatory = $true)]
    [string]$Provider,
    [Parameter(Mandatory = $true)]
    [string]$Container,
    [Parameter(Mandatory = $true)]
    [int]$ProviderType,
    [Parameter(Mandatory = $true)]
    [int]$KeySpec
  )

  [CertificateKeyProviderBinding]::Set(
    $Certificate,
    $Provider,
    $Container,
    [uint32]$ProviderType,
    [uint32]$KeySpec
  )
}

$originalBinding = try {
  Get-KeyBinding -Certificate $certificate
} catch {
  # A software duplicate may have been intentionally removed before this
  # repair. Keep a metadata-only backup and continue with the verified
  # hardware container instead of requiring the removed key to be usable.
  [pscustomobject]@{
    Provider = $null
    ProviderType = 0
    Container = $null
    KeySpec = 0
    HardwareBacked = $false
    PreviousBindingError = $_.Exception.Message
  }
}
$backupDirectory = Join-Path `
  (Join-Path $certificateDirectory 'archive') `
  "admin1-rutoken-binding-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
New-Item -ItemType Directory -Path $backupDirectory -Force | Out-Null
$publicCertificateBackup = Join-Path $backupDirectory 'admin1-public.cer'
$bindingBackup = Join-Path $backupDirectory 'original-binding.json'
$targetPropertyFile = Join-Path $backupDirectory 'rutoken-binding.inf'
$rollbackPropertyFile = Join-Path $backupDirectory 'original-binding.inf'
$clearPropertyFile = Join-Path $backupDirectory 'clear-binding.inf'
$verificationScript = Join-Path $backupDirectory 'verify-binding.ps1'

Export-Certificate -Cert $certificate -FilePath $publicCertificateBackup -Force | Out-Null
$originalBinding | ConvertTo-Json | Set-Content -LiteralPath $bindingBackup -Encoding UTF8
[System.IO.File]::WriteAllText(
  $clearPropertyFile,
  "[Properties]`r`n2 = Empty`r`n",
  [System.Text.Encoding]::Unicode
)
Write-ProviderPropertyFile `
  -Path $targetPropertyFile `
  -Provider $ProviderName `
  -Container $ContainerName `
  -ProviderType 1 `
  -KeySpec 1

if (
  -not [string]::IsNullOrWhiteSpace($originalBinding.Provider) -and
  -not [string]::IsNullOrWhiteSpace($originalBinding.Container)
) {
  Write-ProviderPropertyFile `
    -Path $rollbackPropertyFile `
    -Provider $originalBinding.Provider `
    -Container $originalBinding.Container `
    -ProviderType $originalBinding.ProviderType `
    -KeySpec $originalBinding.KeySpec
}

$verificationSource = @'
param(
  [Parameter(Mandatory = $true)]
  [string]$Thumbprint
)
$ErrorActionPreference = 'Stop'
$certificate = Get-ChildItem -Path Cert:\CurrentUser\My | Where-Object {
  ($_.Thumbprint -replace '\s', '').ToUpperInvariant() -eq $Thumbprint
} | Select-Object -First 1
if ($null -eq $certificate) {
  throw 'Certificate not found in the fresh verification process.'
}
$rsa = $null
try {
  $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
  if ($null -eq $rsa) {
    throw 'Private-key binding is unavailable in the fresh verification process.'
  }
  if ($rsa -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
    $container = $rsa.CspKeyContainerInfo
    [pscustomobject]@{
      Provider = $container.ProviderName
      Container = $container.KeyContainerName
      HardwareBacked = $container.HardwareDevice -or $container.Removable -or
        $container.ProviderName -match 'Rutoken|Aktiv|Smart Card'
    } | ConvertTo-Json -Compress
  } elseif ($rsa -is [System.Security.Cryptography.RSACng]) {
    $provider = $rsa.Key.Provider.Provider
    [pscustomobject]@{
      Provider = $provider
      Container = $rsa.Key.KeyName
      HardwareBacked = $provider -match 'Rutoken|Aktiv|Smart Card'
    } | ConvertTo-Json -Compress
  } else {
    [pscustomobject]@{
      Provider = $rsa.GetType().FullName
      Container = $null
      HardwareBacked = $false
    } | ConvertTo-Json -Compress
  }
} finally {
  if ($null -ne $rsa) {
    $rsa.Dispose()
  }
}
'@
[System.IO.File]::WriteAllText(
  $verificationScript,
  $verificationSource,
  [System.Text.UTF8Encoding]::new($false)
)

Write-Output "Public certificate and original binding metadata backed up: $backupDirectory"
try {
  Set-KeyProviderBinding `
    -Certificate $certificate `
    -Provider $ProviderName `
    -Container $ContainerName `
    -ProviderType 1 `
    -KeySpec 1
} catch {
  throw "Windows failed to bind the certificate to the matching Rutoken container: $($_.Exception.Message)"
}

$verificationOutput = & powershell.exe `
  -NoProfile `
  -ExecutionPolicy Bypass `
  -File $verificationScript `
  -Thumbprint $normalizedThumbprint
$verificationExitCode = $LASTEXITCODE
$verifiedBinding = $null
if ($verificationExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($verificationOutput)) {
  try {
    $verifiedBinding = $verificationOutput | ConvertFrom-Json
  } catch {
    $verifiedBinding = $null
  }
}
$bindingVerified = $null -ne $verifiedBinding -and
  $verifiedBinding.HardwareBacked -eq $true -and
  $verifiedBinding.Provider -eq $ProviderName -and
  $verifiedBinding.Container -eq $ContainerName

if (-not $bindingVerified) {
  if (
    -not [string]::IsNullOrWhiteSpace($originalBinding.Provider) -and
    -not [string]::IsNullOrWhiteSpace($originalBinding.Container)
  ) {
    Set-KeyProviderBinding `
      -Certificate $certificate `
      -Provider $originalBinding.Provider `
      -Container $originalBinding.Container `
      -ProviderType $originalBinding.ProviderType `
      -KeySpec $originalBinding.KeySpec
  }
  $detectedProvider = if ($null -ne $verifiedBinding) {
    $verifiedBinding.Provider
  } else {
    'unavailable'
  }
  throw "The Rutoken binding could not be verified in a fresh PowerShell process. Detected provider: '$detectedProvider'. The script attempted to restore the original binding."
}

Write-Output 'Certificate binding repaired successfully.'
Write-Output "Provider: $ProviderName"
Write-Output "Container: $ContainerName"
Write-Output 'Hardware backed: True'
