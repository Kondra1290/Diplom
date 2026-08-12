param(
  [switch]$Force
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

$opensslPath = 'C:\Program Files\Git\usr\bin\openssl.exe'
$certificateDirectory = Join-Path $script:ProjectRoot 'backend\certs'
$caCertificatePath = Join-Path $certificateDirectory 'opa-ca-cert.pem'
$caKeyPath = Join-Path $certificateDirectory 'opa-ca-key.pem'
$serverCertificatePath = Join-Path $certificateDirectory 'opa-server-cert.pem'
$serverKeyPath = Join-Path $certificateDirectory 'opa-server-key.pem'
$serverRequestPath = Join-Path $certificateDirectory 'opa-server.csr'
$clientCertificatePath = Join-Path $certificateDirectory 'opa-client-cert.pem'
$clientKeyPath = Join-Path $certificateDirectory 'opa-client-key.pem'
$clientRequestPath = Join-Path $certificateDirectory 'opa-client.csr'
$serverExtensionPath = Join-Path $certificateDirectory 'opa-server.ext'
$clientExtensionPath = Join-Path $certificateDirectory 'opa-client.ext'

foreach ($requiredPath in @($opensslPath)) {
  if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
    throw "Required OPA TLS input was not found: $requiredPath"
  }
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
    Write-Output 'OPA mTLS certificates already exist.'
    exit 0
  }

  throw 'OPA TLS material is incomplete. Run this script with -Force to recreate it.'
}

Set-Content -LiteralPath $serverExtensionPath -Encoding ascii -Value @(
  'basicConstraints=critical,CA:FALSE',
  'keyUsage=critical,digitalSignature,keyEncipherment',
  'extendedKeyUsage=serverAuth',
  'subjectAltName=DNS:localhost,IP:127.0.0.1'
)
Set-Content -LiteralPath $clientExtensionPath -Encoding ascii -Value @(
  'basicConstraints=critical,CA:FALSE',
  'keyUsage=critical,digitalSignature,keyEncipherment',
  'extendedKeyUsage=clientAuth'
)

try {
  & $opensslPath genrsa -out $caKeyPath 3072
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create the OPA CA private key.' }
  & $opensslPath req -x509 -new -sha256 -days 3650 -key $caKeyPath -subj '/CN=Password Manager OPA CA' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign' -out $caCertificatePath
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create the OPA CA certificate.' }

  & $opensslPath genrsa -out $serverKeyPath 3072
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create the OPA server private key.' }
  & $opensslPath req -new -sha256 -key $serverKeyPath -subj '/CN=localhost' -out $serverRequestPath
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create the OPA server CSR.' }
  & $opensslPath x509 -req -sha256 -days 825 -in $serverRequestPath -CA $caCertificatePath -CAkey $caKeyPath -CAcreateserial -extfile $serverExtensionPath -out $serverCertificatePath
  if ($LASTEXITCODE -ne 0) { throw 'Failed to sign the OPA server certificate.' }

  & $opensslPath genrsa -out $clientKeyPath 3072
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create the OPA client private key.' }
  & $opensslPath req -new -sha256 -key $clientKeyPath -subj '/CN=password-manager-backend-opa' -out $clientRequestPath
  if ($LASTEXITCODE -ne 0) { throw 'Failed to create the OPA client CSR.' }
  & $opensslPath x509 -req -sha256 -days 825 -in $clientRequestPath -CA $caCertificatePath -CAkey $caKeyPath -CAcreateserial -extfile $clientExtensionPath -out $clientCertificatePath
  if ($LASTEXITCODE -ne 0) { throw 'Failed to sign the OPA client certificate.' }
} finally {
  foreach ($temporaryPath in @($serverRequestPath, $clientRequestPath, $serverExtensionPath, $clientExtensionPath)) {
    Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
  }
}

Write-Output 'OPA HTTPS/mTLS certificate material created.'
