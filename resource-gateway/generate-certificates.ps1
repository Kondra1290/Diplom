param([switch]$Force)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$pkiDirectory = Join-Path $PSScriptRoot 'pki'
$backendCertificateDirectory = Join-Path $projectRoot 'backend\certs'
$opensslCandidates = @(
  (Get-Command openssl.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1),
  'C:\Program Files\Git\usr\bin\openssl.exe',
  'C:\Program Files\Git\mingw64\bin\openssl.exe'
) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) }

if ($opensslCandidates.Count -eq 0) {
  throw 'OpenSSL was not found. Install Git for Windows or add openssl.exe to PATH.'
}

$openssl = $opensslCandidates[0]
$caKey = Join-Path $pkiDirectory 'ca-key.pem'
$caCertificate = Join-Path $pkiDirectory 'ca-cert.pem'
$serverKey = Join-Path $pkiDirectory 'server-key.pem'
$serverRequest = Join-Path $pkiDirectory 'server.csr'
$serverCertificate = Join-Path $pkiDirectory 'server-cert.pem'
$clientKey = Join-Path $backendCertificateDirectory 'resource-gateway-client-key.pem'
$clientRequest = Join-Path $pkiDirectory 'client.csr'
$clientCertificate = Join-Path $backendCertificateDirectory 'resource-gateway-client-cert.pem'
$backendCaCertificate = Join-Path $backendCertificateDirectory 'resource-target-ca-cert.pem'
$generatedFiles = @(
  $caKey,
  $caCertificate,
  $serverKey,
  $serverRequest,
  $serverCertificate,
  $clientKey,
  $clientRequest,
  $clientCertificate,
  $backendCaCertificate
)

if (-not $Force -and ($generatedFiles | Where-Object { Test-Path -LiteralPath $_ })) {
  throw 'Resource gateway certificate material already exists. Use -Force only when intentionally rotating every gateway certificate.'
}

New-Item -ItemType Directory -Path $pkiDirectory -Force | Out-Null
New-Item -ItemType Directory -Path $backendCertificateDirectory -Force | Out-Null

& $openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out $caKey
if ($LASTEXITCODE -ne 0) { throw 'Could not generate the resource gateway CA key.' }

& $openssl req -x509 -new -sha256 -days 3650 -key $caKey -subj '/CN=Password Manager Resource Gateway CA' -out $caCertificate
if ($LASTEXITCODE -ne 0) { throw 'Could not generate the resource gateway CA certificate.' }

& $openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out $serverKey
if ($LASTEXITCODE -ne 0) { throw 'Could not generate the resource gateway server key.' }

& $openssl req -new -sha256 -key $serverKey -subj '/CN=resource-gateway.corp.test' -out $serverRequest
if ($LASTEXITCODE -ne 0) { throw 'Could not generate the resource gateway server request.' }

& $openssl x509 -req -sha256 -days 825 -in $serverRequest -CA $caCertificate -CAkey $caKey -CAcreateserial -extfile (Join-Path $PSScriptRoot 'server.ext') -out $serverCertificate
if ($LASTEXITCODE -ne 0) { throw 'Could not sign the resource gateway server certificate.' }

& $openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out $clientKey
if ($LASTEXITCODE -ne 0) { throw 'Could not generate the backend gateway client key.' }

& $openssl req -new -sha256 -key $clientKey -subj '/CN=password-manager-backend' -out $clientRequest
if ($LASTEXITCODE -ne 0) { throw 'Could not generate the backend gateway client request.' }

& $openssl x509 -req -sha256 -days 825 -in $clientRequest -CA $caCertificate -CAkey $caKey -CAcreateserial -extfile (Join-Path $PSScriptRoot 'client.ext') -out $clientCertificate
if ($LASTEXITCODE -ne 0) { throw 'Could not sign the backend gateway client certificate.' }

Copy-Item -LiteralPath $caCertificate -Destination $backendCaCertificate -Force

Write-Output "Resource gateway server certificate: $serverCertificate"
Write-Output "Backend mTLS client certificate: $clientCertificate"
Write-Output "Backend resource CA certificate: $backendCaCertificate"
Write-Output 'The generated CA private key is for the development stand only. Keep a production CA offline or use the organization PKI.'
