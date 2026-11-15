param(
  [string]$ReceiverDnsName = 'audit-receiver.corp.test',
  [string]$ReceiverIpAddress = '192.168.56.13',
  [string]$BackendUriSan = 'urn:pam:backend:audit-checkpoint',
  [switch]$Force
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

$opensslPath = 'C:\Program Files\Git\usr\bin\openssl.exe'
$certificateDirectory = Join-Path $script:ProjectRoot 'backend\certs'
$prefix = 'audit-receiver'
$caCertificatePath = Join-Path $certificateDirectory "$prefix-ca-cert.pem"
$caKeyPath = Join-Path $certificateDirectory "$prefix-ca-key.pem"
$serverCertificatePath = Join-Path $certificateDirectory "$prefix-server-cert.pem"
$serverKeyPath = Join-Path $certificateDirectory "$prefix-server-key.pem"
$serverRequestPath = Join-Path $certificateDirectory "$prefix-server.csr"
$clientCertificatePath = Join-Path $certificateDirectory "$prefix-client-cert.pem"
$clientKeyPath = Join-Path $certificateDirectory "$prefix-client-key.pem"
$clientRequestPath = Join-Path $certificateDirectory "$prefix-client.csr"
$serverExtensionPath = Join-Path $certificateDirectory "$prefix-server.ext"
$clientExtensionPath = Join-Path $certificateDirectory "$prefix-client.ext"

if (-not (Test-Path -LiteralPath $opensslPath -PathType Leaf)) {
  throw "OpenSSL was not found: $opensslPath"
}

$outputs = @(
  $caCertificatePath,
  $caKeyPath,
  $serverCertificatePath,
  $serverKeyPath,
  $clientCertificatePath,
  $clientKeyPath
)
$existingOutputs = @($outputs | Where-Object { Test-Path -LiteralPath $_ })
if (-not $Force -and $existingOutputs.Count -gt 0) {
  if ($existingOutputs.Count -eq $outputs.Count) {
    Write-Output 'Audit Receiver mTLS certificates already exist.'
    exit 0
  }
  throw 'Audit Receiver TLS material is incomplete. Use -Force to recreate it.'
}

Set-Content -LiteralPath $serverExtensionPath -Encoding ascii -Value @(
  'basicConstraints=critical,CA:FALSE',
  'keyUsage=critical,digitalSignature,keyEncipherment',
  'extendedKeyUsage=serverAuth',
  "subjectAltName=DNS:$ReceiverDnsName,IP:$ReceiverIpAddress"
)
Set-Content -LiteralPath $clientExtensionPath -Encoding ascii -Value @(
  'basicConstraints=critical,CA:FALSE',
  'keyUsage=critical,digitalSignature,keyEncipherment',
  'extendedKeyUsage=clientAuth',
  "subjectAltName=URI:$BackendUriSan"
)

try {
  & $opensslPath genrsa -out $caKeyPath 3072
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create the Audit Receiver CA key.' }
  & $opensslPath req -x509 -new -sha256 -days 3650 -key $caKeyPath -subj '/CN=Password Manager Audit Receiver CA' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign' -out $caCertificatePath
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create the Audit Receiver CA certificate.' }

  & $opensslPath genrsa -out $serverKeyPath 3072
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create the Audit Receiver server key.' }
  & $opensslPath req -new -sha256 -key $serverKeyPath -subj "/CN=$ReceiverDnsName" -out $serverRequestPath
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create the Audit Receiver server CSR.' }
  & $opensslPath x509 -req -sha256 -days 397 -in $serverRequestPath -CA $caCertificatePath -CAkey $caKeyPath -CAcreateserial -extfile $serverExtensionPath -out $serverCertificatePath
  if ($LASTEXITCODE -ne 0) { throw 'Failed to sign the Audit Receiver server certificate.' }

  & $opensslPath genrsa -out $clientKeyPath 3072
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create the Audit Receiver client key.' }
  & $opensslPath req -new -sha256 -key $clientKeyPath -subj '/CN=password-manager-backend-audit-checkpoint' -out $clientRequestPath
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create the Audit Receiver client CSR.' }
  & $opensslPath x509 -req -sha256 -days 825 -in $clientRequestPath -CA $caCertificatePath -CAkey $caKeyPath -CAcreateserial -extfile $clientExtensionPath -out $clientCertificatePath
  if ($LASTEXITCODE -ne 0) { throw 'Failed to sign the Audit Receiver client certificate.' }

  & $opensslPath verify -CAfile $caCertificatePath $serverCertificatePath $clientCertificatePath
  if ($LASTEXITCODE -ne 0) { throw 'Audit Receiver certificate-chain verification failed.' }
} finally {
  foreach ($temporaryPath in @(
    $serverRequestPath,
    $clientRequestPath,
    $serverExtensionPath,
    $clientExtensionPath
  )) {
    Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
  }
}

Write-Output 'Audit Receiver HTTPS/mTLS certificate material created.'
Write-Output "Expected backend URI SAN: $BackendUriSan"
