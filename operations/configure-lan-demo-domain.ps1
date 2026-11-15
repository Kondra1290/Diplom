[CmdletBinding()]
param(
  [ValidatePattern('^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$')]
  [string]$Domain = 'diplom.demo.test',

  [Parameter(Mandatory)]
  [string]$ServerAddress,

  [string]$WindowsVmServerAddress = '192.168.56.1',

  [string[]]$AdditionalIpSan = @('192.168.56.1'),

  [ValidateRange(1, 397)]
  [int]$CertificateValidityDays = 397,

  [switch]$EnableTrustedDeviceRequirement,
  [switch]$ConfigureFirewall,
  [switch]$ConfigureLocalClient,
  [switch]$Apply
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$projectRoot = Split-Path -Parent $PSScriptRoot
$backendRoot = Join-Path $projectRoot 'backend'
$certificateRoot = Join-Path $backendRoot 'certs'
$backendEnvironmentPath = Join-Path $backendRoot '.env'
$frontendEnvironmentPath = Join-Path $projectRoot 'frontend\.env.local'
$serverCertificatePath = Join-Path $certificateRoot 'server-cert.pem'
$serverKeyPath = Join-Path $certificateRoot 'server-key.pem'
$serverRequestPath = Join-Path $certificateRoot 'server.csr'
$caCertificatePath = Join-Path $certificateRoot 'ca-cert.pem'
$caKeyPath = Join-Path $certificateRoot 'ca-key.pem'
$clientKitPath = Join-Path $projectRoot 'lan-demo-client-kit'

function Resolve-OpenSslPath {
  $command = Get-Command openssl.exe -ErrorAction SilentlyContinue
  if ($command) { return $command.Source }

  $gitOpenSsl = 'C:\Program Files\Git\usr\bin\openssl.exe'
  if (Test-Path -LiteralPath $gitOpenSsl -PathType Leaf) { return $gitOpenSsl }
  throw 'OpenSSL was not found. Install Git for Windows or add openssl.exe to PATH.'
}

function Assert-SuccessfulNativeCommand {
  param([Parameter(Mandatory)][string]$Description)
  if ($LASTEXITCODE -ne 0) { throw "$Description failed with exit code $LASTEXITCODE." }
}

function Read-EnvironmentSettings {
  param([Parameter(Mandatory)][string]$Path)
  $values = [ordered]@{}
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $values }
  foreach ($line in [IO.File]::ReadAllLines($Path)) {
    if ($line -match '^\s*([^#=\s]+)\s*=(.*)$') {
      $values[$matches[1]] = $matches[2].Trim()
    }
  }
  return $values
}

function Merge-OriginList {
  param(
    [string]$Current,
    [Parameter(Mandatory)][string[]]$Required
  )
  $values = [System.Collections.Generic.List[string]]::new()
  foreach ($value in @($Current -split ',') + $Required) {
    $normalized = $value.Trim().TrimEnd('/')
    if ($normalized -and -not $values.Contains($normalized)) { $values.Add($normalized) }
  }
  return $values -join ','
}

function Set-EnvironmentSettings {
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][System.Collections.IDictionary]$Updates
  )
  $lines = [System.Collections.Generic.List[string]]::new()
  $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  if (Test-Path -LiteralPath $Path -PathType Leaf) {
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
      if ($line -match '^\s*([^#=\s]+)\s*=') {
        $name = $matches[1]
        if ($Updates.Contains($name)) {
          if ($seen.Add($name)) { $lines.Add("$name=$($Updates[$name])") }
          continue
        }
      }
      $lines.Add($line)
    }
  }
  foreach ($entry in $Updates.GetEnumerator()) {
    if ($seen.Add([string]$entry.Key)) { $lines.Add("$($entry.Key)=$($entry.Value)") }
  }
  $temporaryPath = "$Path.lan-domain-$([Guid]::NewGuid().ToString('N')).tmp"
  [IO.File]::WriteAllLines($temporaryPath, $lines, [Text.UTF8Encoding]::new($false))
  Move-Item -LiteralPath $temporaryPath -Destination $Path -Force
}

function Test-IsAdministrator {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = [Security.Principal.WindowsPrincipal]::new($identity)
  return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Set-DemoFirewallRules {
  & (Join-Path $PSScriptRoot 'configure-lan-demo-firewall.ps1')
}

$parsedServerAddress = $null
if (-not [Net.IPAddress]::TryParse($ServerAddress, [ref]$parsedServerAddress) -or $parsedServerAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
  throw 'ServerAddress must be an IPv4 address reachable from the demonstration LAN.'
}
if ($parsedServerAddress.IPAddressToString -eq '127.0.0.1' -or $parsedServerAddress.IPAddressToString -eq '0.0.0.0') {
  throw 'ServerAddress must not be a loopback or wildcard address.'
}
$parsedWindowsVmServerAddress = $null
if (-not [Net.IPAddress]::TryParse($WindowsVmServerAddress, [ref]$parsedWindowsVmServerAddress) -or $parsedWindowsVmServerAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
  throw 'WindowsVmServerAddress must be an IPv4 address.'
}
if (($ConfigureFirewall -or $ConfigureLocalClient) -and -not (Test-IsAdministrator)) {
  throw 'Run this command from an elevated PowerShell when ConfigureFirewall or ConfigureLocalClient is requested.'
}

foreach ($requiredPath in @($backendEnvironmentPath, $serverCertificatePath, $serverKeyPath, $caCertificatePath, $caKeyPath)) {
  if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) { throw "Required file was not found: $requiredPath" }
}

$openssl = Resolve-OpenSslPath
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupPath = Join-Path $projectRoot ".backups\lan-demo-domain\$timestamp"
$stagingPath = Join-Path ([IO.Path]::GetTempPath()) "pam-lan-domain-$([Guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $stagingPath -Force | Out-Null

try {
  $sanIpAddresses = [System.Collections.Generic.List[string]]::new()
  foreach ($candidate in @('127.0.0.1', $ServerAddress, $WindowsVmServerAddress) + $AdditionalIpSan) {
    $parsedCandidate = $null
    if (-not [Net.IPAddress]::TryParse($candidate, [ref]$parsedCandidate) -or $parsedCandidate.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
      throw "Invalid IPv4 SAN value: $candidate"
    }
    $normalized = $parsedCandidate.IPAddressToString
    if (-not $sanIpAddresses.Contains($normalized)) { $sanIpAddresses.Add($normalized) }
  }

  $extensionPath = Join-Path $stagingPath 'server.ext'
  $candidateRequestPath = Join-Path $stagingPath 'server.csr'
  $candidateCertificatePath = Join-Path $stagingPath 'server-cert.pem'
  $serialPath = Join-Path $stagingPath 'ca-cert.srl'
  $san = @('DNS:localhost', "DNS:$Domain") + @($sanIpAddresses | ForEach-Object { "IP:$_" })
  @(
    '[server_cert]',
    'basicConstraints=critical,CA:FALSE',
    'keyUsage=critical,digitalSignature,keyEncipherment',
    'extendedKeyUsage=serverAuth',
    "subjectAltName=$($san -join ',')",
    'subjectKeyIdentifier=hash',
    'authorityKeyIdentifier=keyid,issuer'
  ) | Set-Content -LiteralPath $extensionPath -Encoding ascii

  & $openssl req -new -sha256 -key $serverKeyPath -subj "/CN=$Domain" -out $candidateRequestPath
  Assert-SuccessfulNativeCommand 'Server certificate request generation'
  & $openssl x509 -req -sha256 -days $CertificateValidityDays -in $candidateRequestPath -CA $caCertificatePath -CAkey $caKeyPath -CAserial $serialPath -CAcreateserial -extfile $extensionPath -extensions server_cert -out $candidateCertificatePath
  Assert-SuccessfulNativeCommand 'Server certificate signing'
  & $openssl verify -CAfile $caCertificatePath $candidateCertificatePath
  Assert-SuccessfulNativeCommand 'Server certificate chain verification'
  & $openssl x509 -in $candidateCertificatePath -noout -checkhost $Domain
  Assert-SuccessfulNativeCommand 'Server certificate DNS SAN verification'
  & $openssl x509 -in $candidateCertificatePath -noout -checkip $ServerAddress
  Assert-SuccessfulNativeCommand 'Server certificate IP SAN verification'

  $backendSettings = Read-EnvironmentSettings -Path $backendEnvironmentPath
  $backendUpdates = [ordered]@{
    FRONTEND_ORIGINS = Merge-OriginList -Current $backendSettings['FRONTEND_ORIGINS'] -Required @("https://${Domain}:5173")
    BACKEND_ORIGINS = Merge-OriginList -Current $backendSettings['BACKEND_ORIGINS'] -Required @("https://${Domain}:3000", "https://${Domain}:3001")
    ENROLLMENT_AGENT_PORT = '3543'
    ENROLLMENT_AGENT_PUBLIC_URL = "https://${Domain}:3543"
    DEVICE_MTLS_PORT = '3545'
    DEVICE_MTLS_HOST = '0.0.0.0'
    DEVICE_MTLS_USER_LOGIN_URL = "https://${Domain}:3000/ldap/device-login"
    TRUSTED_USER_PORTAL_HOST = '::'
    TRUSTED_BROWSER_PORTAL_PORT = '3001'
    TRUSTED_BROWSER_PORTAL_HOST = '::'
    TRUSTED_WORKSTATION_ENTRY_URL = "https://${Domain}:5173/"
  }
  if ($EnableTrustedDeviceRequirement) { $backendUpdates['TRUSTED_DEVICE_AUTH_REQUIRED'] = 'true' }
  $frontendUpdates = [ordered]@{
    VITE_API_URL = "https://${Domain}:3000"
    VITE_FRONTEND_URL = "https://${Domain}:5173"
  }

  $ca = [Security.Cryptography.X509Certificates.X509Certificate2]::new($caCertificatePath)
  $caFingerprint = $ca.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)

  Write-Output 'Planned LAN demonstration configuration:'
  Write-Output "  Domain: $Domain"
  Write-Output "  Server address: $ServerAddress"
  Write-Output "  Frontend: https://${Domain}:5173"
  Write-Output "  Browser portal: https://${Domain}:3001"
  Write-Output "  CA SHA-256: $caFingerprint"
  Write-Output "  Trusted-device enforcement: $([bool]$EnableTrustedDeviceRequirement)"
  Write-Output "  Windows Firewall: $([bool]$ConfigureFirewall)"
  Write-Output "  Configure this computer as a client: $([bool]$ConfigureLocalClient)"

  if (-not $Apply) {
    Write-Output 'Preview only. Run with -Apply to update certificates and environment files.'
    exit 0
  }

  New-Item -ItemType Directory -Path $backupPath -Force | Out-Null
  Copy-Item -LiteralPath $backendEnvironmentPath -Destination (Join-Path $backupPath 'backend.env')
  if (Test-Path -LiteralPath $frontendEnvironmentPath -PathType Leaf) {
    Copy-Item -LiteralPath $frontendEnvironmentPath -Destination (Join-Path $backupPath 'frontend.env.local')
  }
  Copy-Item -LiteralPath $serverCertificatePath -Destination (Join-Path $backupPath 'server-cert.pem')
  if (Test-Path -LiteralPath $serverRequestPath -PathType Leaf) {
    Copy-Item -LiteralPath $serverRequestPath -Destination (Join-Path $backupPath 'server.csr')
  }

  try {
    Copy-Item -LiteralPath $candidateCertificatePath -Destination $serverCertificatePath -Force
    Copy-Item -LiteralPath $candidateRequestPath -Destination $serverRequestPath -Force
    Set-EnvironmentSettings -Path $backendEnvironmentPath -Updates $backendUpdates
    Set-EnvironmentSettings -Path $frontendEnvironmentPath -Updates $frontendUpdates
    if ($ConfigureFirewall) { Set-DemoFirewallRules }

    if (Test-Path -LiteralPath $clientKitPath) {
      $resolvedKit = (Resolve-Path -LiteralPath $clientKitPath).Path
      $resolvedRoot = (Resolve-Path -LiteralPath $projectRoot).Path
      if (-not $resolvedKit.StartsWith($resolvedRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to replace client kit outside the project: $resolvedKit"
      }
      Remove-Item -LiteralPath $resolvedKit -Recurse -Force
    }
    New-Item -ItemType Directory -Path $clientKitPath -Force | Out-Null
    Copy-Item -LiteralPath $caCertificatePath -Destination (Join-Path $clientKitPath 'server-ca.cer')
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'configure-lan-demo-client.ps1') -Destination $clientKitPath
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'configure-lan-demo-client.sh') -Destination $clientKitPath
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'configure-windows-vm.cmd') -Destination $clientKitPath
    [ordered]@{
      domain = $Domain
      serverAddress = $ServerAddress
      windowsVmServerAddress = $WindowsVmServerAddress
      caSha256 = $caFingerprint
      frontendUrl = "https://${Domain}:5173"
      note = 'Use windowsVmServerAddress from a Windows virtual machine connected to the host-only network.'
    } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $clientKitPath 'client-config.json') -Encoding utf8

    if ($ConfigureLocalClient) {
      & (Join-Path $PSScriptRoot 'configure-lan-demo-client.ps1') -Domain $Domain -ServerAddress $ServerAddress -CaCertificatePath $caCertificatePath -ExpectedCaSha256 $caFingerprint
    }
  } catch {
    Copy-Item -LiteralPath (Join-Path $backupPath 'backend.env') -Destination $backendEnvironmentPath -Force
    if (Test-Path -LiteralPath (Join-Path $backupPath 'frontend.env.local')) {
      Copy-Item -LiteralPath (Join-Path $backupPath 'frontend.env.local') -Destination $frontendEnvironmentPath -Force
    }
    Copy-Item -LiteralPath (Join-Path $backupPath 'server-cert.pem') -Destination $serverCertificatePath -Force
    if (Test-Path -LiteralPath (Join-Path $backupPath 'server.csr')) {
      Copy-Item -LiteralPath (Join-Path $backupPath 'server.csr') -Destination $serverRequestPath -Force
    }
    throw
  }

  Write-Output "Backup created: $backupPath"
  Write-Output "Client kit created: $clientKitPath"
  Write-Output 'Restart the project to load the new certificate and URLs.'
} finally {
  if (Test-Path -LiteralPath $stagingPath) { Remove-Item -LiteralPath $stagingPath -Recurse -Force }
}
