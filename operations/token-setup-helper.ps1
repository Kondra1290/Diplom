[CmdletBinding()]
param(
  [string]$ApiUrl,
  [string]$ProviderName = 'Aktiv ruToken CSP v1.0',
  [ValidateLength(1, 512)]
  [string]$ContainerId
)

$ErrorActionPreference = 'Stop'
$hardwareKey = $null
$publicCertificate = $null
$boundCertificate = $null
$chainCertificates = [System.Collections.Generic.List[Security.Cryptography.X509Certificates.X509Certificate2]]::new()
$installedIntermediateThumbprints = [System.Collections.Generic.List[string]]::new()
$setupCompleted = $false

function Resolve-TokenSetupApiUrl {
  param([string]$ExplicitApiUrl)

  $resolved = $ExplicitApiUrl
  if ([string]::IsNullOrWhiteSpace($resolved)) {
    $agentConfigPath = Join-Path $env:LOCALAPPDATA 'PasswordManager\trusted-workstation-agent.json'
    if (Test-Path -LiteralPath $agentConfigPath -PathType Leaf) {
      try {
        $agentConfig = [IO.File]::ReadAllText($agentConfigPath) | ConvertFrom-Json
        $configuredUrl = $agentConfig.PSObject.Properties['enrollmentAgentUrl']
        if ($null -ne $configuredUrl -and -not [string]::IsNullOrWhiteSpace([string]$configuredUrl.Value)) {
          $resolved = [string]$configuredUrl.Value
        } else {
          # Older trusted-workstation packages did not save the enrollment
          # endpoint. It is on port 3543 of the same server as device mTLS.
          $deviceUrlProperty = $agentConfig.PSObject.Properties['deviceMtlsUrl']
          if ($null -ne $deviceUrlProperty -and -not [string]::IsNullOrWhiteSpace([string]$deviceUrlProperty.Value)) {
            $builder = [UriBuilder]([Uri][string]$deviceUrlProperty.Value)
            $builder.Port = 3543
            $builder.Path = '/'
            $builder.Query = ''
            $builder.Fragment = ''
            $resolved = $builder.Uri.AbsoluteUri
          }
        }
      } catch {
        throw "Не удалось прочитать адрес PAM из конфигурации доверенного рабочего места '$agentConfigPath': $($_.Exception.Message)"
      }
    }
  }

  if ([string]::IsNullOrWhiteSpace($resolved)) {
    $resolved = 'https://localhost:3543'
  }
  $uri = $null
  if (-not [Uri]::TryCreate($resolved, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https') {
    throw "Адрес сервера настройки токена должен быть абсолютным HTTPS URL: $resolved"
  }
  return $uri.AbsoluteUri.TrimEnd('/')
}

$ApiUrl = Resolve-TokenSetupApiUrl -ExplicitApiUrl $ApiUrl

if ($null -eq ('PamRsaSubjectPublicKeyInfo' -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Security.Cryptography;

public static class PamRsaSubjectPublicKeyInfo
{
    private static byte[] Join(params byte[][] values)
    {
        var output = new List<byte>();
        foreach (var value in values) output.AddRange(value);
        return output.ToArray();
    }

    private static byte[] Length(int value)
    {
        if (value < 128) return new byte[] { (byte)value };
        var bytes = new List<byte>();
        while (value > 0)
        {
            bytes.Insert(0, (byte)(value & 0xff));
            value >>= 8;
        }
        bytes.Insert(0, (byte)(0x80 | bytes.Count));
        return bytes.ToArray();
    }

    private static byte[] Tlv(byte tag, byte[] value)
    {
        return Join(new byte[] { tag }, Length(value.Length), value);
    }

    private static byte[] Integer(byte[] value)
    {
        int offset = 0;
        while (offset < value.Length - 1 && value[offset] == 0) offset++;
        var normalized = new byte[value.Length - offset];
        Buffer.BlockCopy(value, offset, normalized, 0, normalized.Length);
        if ((normalized[0] & 0x80) != 0)
            normalized = Join(new byte[] { 0 }, normalized);
        return Tlv(0x02, normalized);
    }

    public static byte[] Export(RSA rsa)
    {
        RSAParameters parameters = rsa.ExportParameters(false);
        byte[] rsaPublicKey = Tlv(
            0x30,
            Join(Integer(parameters.Modulus), Integer(parameters.Exponent)));
        byte[] rsaAlgorithm = Tlv(
            0x30,
            new byte[] {
                0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
                0x0d, 0x01, 0x01, 0x01, 0x05, 0x00
            });
        byte[] subjectPublicKey = Tlv(0x03, Join(new byte[] { 0 }, rsaPublicKey));
        return Tlv(0x30, Join(rsaAlgorithm, subjectPublicKey));
    }
}
'@
}

function ConvertFrom-PemCertificate {
  param([Parameter(Mandatory=$true)][string]$Pem)
  $base64 = ($Pem -replace '-----BEGIN CERTIFICATE-----', '' `
                  -replace '-----END CERTIFICATE-----', '' `
                  -replace '\s', '')
  return [Security.Cryptography.X509Certificates.X509Certificate2]::new(
    [Convert]::FromBase64String($base64)
  )
}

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
  param(
    [Parameter(Mandatory=$true)][string]$Name,
    [switch]$NoPrompt
  )
  $parameters = [Security.Cryptography.CspParameters]::new(1, $ProviderName, $Name)
  $parameters.KeyNumber = [int][Security.Cryptography.KeyNumber]::Exchange
  $parameters.Flags = [Security.Cryptography.CspProviderFlags]::UseExistingKey
  if ($NoPrompt) {
    $parameters.Flags = $parameters.Flags -bor [Security.Cryptography.CspProviderFlags]::NoPrompt
  }
  $key = [Security.Cryptography.RSACryptoServiceProvider]::new($parameters)
  if (-not ($key.CspKeyContainerInfo.HardwareDevice -or $key.CspKeyContainerInfo.Removable)) {
    $key.Dispose()
    throw "Container '$Name' is not backed by a removable or hardware device."
  }
  return $key
}

function Get-PublicKeyFingerprint {
  param([Parameter(Mandatory=$true)][Security.Cryptography.RSA]$Key)
  $sha256 = [Security.Cryptography.SHA256]::Create()
  try {
    $digest = $sha256.ComputeHash([PamRsaSubjectPublicKeyInfo]::Export($Key))
  } finally {
    $sha256.Dispose()
  }
  return [Convert]::ToBase64String($digest).TrimEnd('=').Replace('+', '-').Replace('/', '_')
}

function Get-HardwareContainerNames {
  # certutil.exe -key tries to load every container that the CSP reports.  A
  # stale "default" Rutoken container can therefore make the provider display
  # a modal "connect Rutoken" dialog before this script has a chance to filter
  # it.  Enumerate names through CryptoAPI with CRYPT_SILENT instead.
  if ($null -eq ('PamSilentCspEnumerator' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

public static class PamSilentCspEnumerator
{
    private const uint ProviderTypeRsaFull = 1;
    private const uint VerifyContext = 0xF0000000;
    private const uint Silent = 0x00000040;
    private const uint EnumerateContainers = 2;
    private const uint First = 1;
    private const uint Next = 2;
    private const int NoMoreItems = 259;

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptAcquireContextW(
        out IntPtr provider,
        string container,
        string providerName,
        uint providerType,
        uint flags);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CryptGetProvParam(
        IntPtr provider,
        uint parameter,
        byte[] data,
        ref uint dataLength,
        uint flags);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CryptReleaseContext(IntPtr provider, uint flags);

    public static string[] Enumerate(string providerName)
    {
        IntPtr provider;
        if (!CryptAcquireContextW(
                out provider,
                null,
                providerName,
                ProviderTypeRsaFull,
                VerifyContext | Silent))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        try
        {
            var names = new List<string>();
            uint enumerationFlag = First;
            while (true)
            {
                var buffer = new byte[4096];
                uint length = (uint)buffer.Length;
                if (!CryptGetProvParam(
                        provider,
                        EnumerateContainers,
                        buffer,
                        ref length,
                        enumerationFlag))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == NoMoreItems)
                    {
                        break;
                    }
                    throw new Win32Exception(error);
                }

                int terminator = Array.IndexOf(buffer, (byte)0, 0, (int)length);
                int nameLength = terminator >= 0 ? terminator : (int)length;
                string name = Encoding.Default.GetString(buffer, 0, nameLength).Trim();
                if (name.Length > 0)
                {
                    names.Add(name);
                }
                enumerationFlag = Next;
            }
            return names.ToArray();
        }
        finally
        {
            CryptReleaseContext(provider, 0);
        }
    }
}
'@
  }

  return @([PamSilentCspEnumerator]::Enumerate($ProviderName))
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
    $registeredContainers = [System.Collections.Generic.List[object]]::new()
    $candidateNames = @(
      Get-HardwareContainerNames |
        Sort-Object { if ($_ -match '^tq-') { 0 } else { 1 } }, { $_ }
    )
    if ($candidateNames.Count -eq 0) {
      throw 'На подключённом аппаратном токене нет контейнеров закрытых ключей. Этот помощник может только восстановить публичный сертификат для существующего ключа. Сначала выполните перевыпуск или замену токена.'
    }
    foreach ($candidateName in $candidateNames) {
      $candidateKey = $null
      try {
        # Stale provider registrations can refer to a default container on a
        # token that is no longer connected. NoPrompt makes the CSP reject
        # such candidates instead of displaying a blocking "connect token"
        # dialog while the helper is only discovering public keys.
        $candidateKey = Open-HardwareContainer -Name $candidateName -NoPrompt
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
            Fingerprint = $candidateFingerprint
            Challenge = $candidateChallenge
          })
        }
      } finally {
        if ($null -ne $candidateKey) { $candidateKey.Dispose() }
      }
    }
    if ($registeredContainers.Count -eq 0) {
      throw 'No connected hardware container is registered in PAM. Insert the assigned token and try again.'
    }
    if ($registeredContainers.Count -gt 1) {
      throw 'More than one registered PAM token is connected. Leave only the token being configured and try again.'
    }
    $ContainerId = $registeredContainers[0].ContainerId
    # Reopen only the selected server-registered key without NoPrompt. This is
    # the single point where the CSP may request the user's PIN.
    $hardwareKey = Open-HardwareContainer -Name $ContainerId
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

  $publicCertificate = ConvertFrom-PemCertificate ([string]$issued.certificate)

  $chainMatches = [regex]::Matches(
    [string]$issued.certificateChain,
    '-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----'
  )
  foreach ($chainMatch in $chainMatches) {
    $chainCertificate = ConvertFrom-PemCertificate $chainMatch.Value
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

  $certificatePublicKey = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey(
    $publicCertificate
  )
  try {
    $certificatePublicKeyFingerprint = Get-PublicKeyFingerprint -Key $certificatePublicKey
  } finally {
    $certificatePublicKey.Dispose()
  }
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
