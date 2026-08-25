param(
  [string]$ServerDnsName = 'postgres.corp.test',
  [string]$ServerIpAddress = '192.168.56.11',
  [int]$ValidityDays = 825,
  [switch]$Force
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$certificateDirectory = Join-Path $projectRoot 'backend\certs'
$opensslPath = 'C:\Program Files\Git\usr\bin\openssl.exe'

if (-not (Test-Path -LiteralPath $opensslPath -PathType Leaf)) {
  throw "OpenSSL was not found: $opensslPath"
}

if ($ValidityDays -lt 30) {
  throw 'ValidityDays must be at least 30 days.'
}

if (-not [Net.IPAddress]::TryParse($ServerIpAddress, [ref]([Net.IPAddress]$null))) {
  throw "Invalid PostgreSQL server IP address: $ServerIpAddress"
}

New-Item -ItemType Directory -Path $certificateDirectory -Force | Out-Null

$paths = [ordered]@{
  caKey = Join-Path $certificateDirectory 'postgres-ca-key.pem'
  caCert = Join-Path $certificateDirectory 'postgres-ca-cert.pem'
  serverKey = Join-Path $certificateDirectory 'postgres-server-key.pem'
  serverCsr = Join-Path $certificateDirectory 'postgres-server.csr'
  serverCert = Join-Path $certificateDirectory 'postgres-server-cert.pem'
  clientKey = Join-Path $certificateDirectory 'postgres-client-key.pem'
  clientCsr = Join-Path $certificateDirectory 'postgres-client.csr'
  clientCert = Join-Path $certificateDirectory 'postgres-client-cert.pem'
}

$existing = @($paths.Values | Where-Object { Test-Path -LiteralPath $_ })
if ($existing.Count -gt 0 -and -not $Force) {
  throw 'PostgreSQL TLS material already exists. Use -Force only for an intentional certificate replacement.'
}

if ($Force) {
  foreach ($path in $paths.Values) {
    if (Test-Path -LiteralPath $path) {
      Remove-Item -LiteralPath $path -Force
    }
  }
}

$temporaryDirectory = Join-Path ([IO.Path]::GetTempPath()) ("pm-postgres-tls-{0}" -f [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporaryDirectory -Force | Out-Null

function Invoke-OpenSsl {
  param([Parameter(Mandatory)][string[]]$Arguments)

  & $opensslPath @Arguments
  if ($LASTEXITCODE -ne 0) {
    throw "OpenSSL failed with exit code $LASTEXITCODE."
  }
}

try {
  $serverExtensions = Join-Path $temporaryDirectory 'server.ext'
  $clientExtensions = Join-Path $temporaryDirectory 'client.ext'

  @(
    'basicConstraints=critical,CA:FALSE',
    'keyUsage=critical,digitalSignature,keyEncipherment',
    'extendedKeyUsage=serverAuth',
    "subjectAltName=DNS:$ServerDnsName,IP:$ServerIpAddress"
  ) | Set-Content -LiteralPath $serverExtensions -Encoding ascii

  @(
    'basicConstraints=critical,CA:FALSE',
    'keyUsage=critical,digitalSignature,keyEncipherment',
    'extendedKeyUsage=clientAuth'
  ) | Set-Content -LiteralPath $clientExtensions -Encoding ascii

  Invoke-OpenSsl @('genrsa', '-out', $paths.caKey, '4096')
  Invoke-OpenSsl @(
    'req', '-x509', '-new', '-sha256',
    '-key', $paths.caKey,
    '-days', '3650',
    '-subj', '/CN=Password Manager PostgreSQL CA',
    '-out', $paths.caCert
  )

  Invoke-OpenSsl @('genrsa', '-out', $paths.serverKey, '3072')
  Invoke-OpenSsl @(
    'req', '-new',
    '-key', $paths.serverKey,
    '-subj', "/CN=$ServerDnsName",
    '-out', $paths.serverCsr
  )
  Invoke-OpenSsl @(
    'x509', '-req', '-sha256',
    '-in', $paths.serverCsr,
    '-CA', $paths.caCert,
    '-CAkey', $paths.caKey,
    '-CAcreateserial',
    '-days', [string]$ValidityDays,
    '-extfile', $serverExtensions,
    '-out', $paths.serverCert
  )

  Invoke-OpenSsl @('genrsa', '-out', $paths.clientKey, '3072')
  Invoke-OpenSsl @(
    'req', '-new',
    '-key', $paths.clientKey,
    '-subj', '/CN=password-manager-backend-postgres',
    '-out', $paths.clientCsr
  )
  Invoke-OpenSsl @(
    'x509', '-req', '-sha256',
    '-in', $paths.clientCsr,
    '-CA', $paths.caCert,
    '-CAkey', $paths.caKey,
    '-CAcreateserial',
    '-days', [string]$ValidityDays,
    '-extfile', $clientExtensions,
    '-out', $paths.clientCert
  )

  Invoke-OpenSsl @(
    'verify', '-CAfile', $paths.caCert,
    $paths.serverCert, $paths.clientCert
  )

  Write-Output "PostgreSQL CA created: $($paths.caCert)"
  Write-Output "PostgreSQL server certificate created for $ServerDnsName and $ServerIpAddress."
  Write-Output 'PostgreSQL backend client certificate created.'
  Write-Output 'Private key values were not printed.'
} finally {
  if (Test-Path -LiteralPath $temporaryDirectory) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force
  }
}
