[CmdletBinding()]
param(
  [ValidatePattern('^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$')]
  [string]$Domain = 'diplom.demo.test',

  [Parameter(Mandatory)]
  [string]$ServerAddress,

  [string]$CaCertificatePath = (Join-Path $PSScriptRoot 'server-ca.cer'),

  [Parameter(Mandatory)]
  [string]$ExpectedCaSha256,

  [switch]$SkipHostsUpdate
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Test-IsAdministrator {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = [Security.Principal.WindowsPrincipal]::new($identity)
  return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Normalize-Fingerprint([string]$Value) {
  return ($Value -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
}

$parsedAddress = $null
if (-not [Net.IPAddress]::TryParse($ServerAddress, [ref]$parsedAddress) -or $parsedAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
  throw 'ServerAddress must be an IPv4 address.'
}
$resolvedCaPath = (Resolve-Path -LiteralPath $CaCertificatePath).Path
$certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($resolvedCaPath)
$basicConstraints = $certificate.Extensions | Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] } | Select-Object -First 1
if (-not $basicConstraints -or -not $basicConstraints.CertificateAuthority) {
  throw 'The supplied certificate is not a CA certificate.'
}
$actualFingerprint = Normalize-Fingerprint $certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
$expectedFingerprint = Normalize-Fingerprint $ExpectedCaSha256
if ($actualFingerprint -ne $expectedFingerprint) {
  throw "CA fingerprint mismatch. Expected $expectedFingerprint, received $actualFingerprint."
}

if (-not $SkipHostsUpdate) {
  if (-not (Test-IsAdministrator)) { throw 'Run elevated PowerShell to update the Windows hosts file.' }
  $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
  $backupRoot = Join-Path $env:ProgramData 'PasswordManager\backups'
  New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
  $backupPath = Join-Path $backupRoot "hosts-before-lan-demo-$(Get-Date -Format 'yyyyMMdd-HHmmss').bak"
  Copy-Item -LiteralPath $hostsPath -Destination $backupPath
  $marker = '# Password Manager LAN demo'
  $lines = [System.Collections.Generic.List[string]]::new()
  foreach ($line in [IO.File]::ReadAllLines($hostsPath)) {
    if ($line.Contains($marker)) { continue }
    $content = ($line -split '#', 2)[0].Trim()
    $fields = @($content -split '\s+' | Where-Object { $_ })
    if ($fields.Count -gt 1 -and $fields[1..($fields.Count - 1)] -contains $Domain) { continue }
    $lines.Add($line)
  }
  $lines.Add("$ServerAddress`t$Domain`t$marker")
  $temporaryHostsPath = Join-Path $backupRoot "hosts-$([Guid]::NewGuid().ToString('N')).tmp"
  [IO.File]::WriteAllLines($temporaryHostsPath, $lines, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText(
    $hostsPath,
    [IO.File]::ReadAllText($temporaryHostsPath, [Text.Encoding]::UTF8),
    [Text.UTF8Encoding]::new($false)
  )
  Remove-Item -LiteralPath $temporaryHostsPath -Force
  Clear-DnsClientCache
  Write-Output "Hosts backup created: $backupPath"
}

$existing = Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Thumbprint -eq $certificate.Thumbprint }
if (-not $existing) {
  Import-Certificate -FilePath $resolvedCaPath -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
}

$resolvedAddresses = @([Net.Dns]::GetHostAddresses($Domain) | ForEach-Object { $_.IPAddressToString })
if ($ServerAddress -notin $resolvedAddresses) {
  throw "$Domain does not resolve to $ServerAddress after configuration."
}

Write-Output "LAN demonstration client configured: $Domain -> $ServerAddress"
Write-Output "Trusted CA SHA-256: $actualFingerprint"
Write-Output "Open https://${Domain}:5173 in the browser."
