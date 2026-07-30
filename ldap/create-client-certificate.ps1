param(
  [ValidatePattern('^[a-zA-Z0-9._-]+$')]
  [string]$Username = 'petrov',

  [switch]$SkipPfx,

  [ValidateRange(30, 825)]
  [int]$ValidityDays = 825,

  [switch]$Renew
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$certificateDirectory = Join-Path $projectRoot 'backend\certs'
$opensslPath = 'C:\Program Files\Git\usr\bin\openssl.exe'
$caCertificatePath = Join-Path $certificateDirectory 'ca-cert.pem'
$caKeyPath = Join-Path $certificateDirectory 'ca-key.pem'
$caSerialPath = Join-Path $certificateDirectory 'ca-cert.srl'
$keyPath = Join-Path $certificateDirectory "$Username-key.pem"
$requestPath = Join-Path $certificateDirectory "$Username.csr"
$extensionPath = Join-Path $certificateDirectory "$Username-client.ext"
$certificatePath = Join-Path $certificateDirectory "$Username-cert.pem"
$pfxPath = Join-Path $certificateDirectory "$Username.pfx"
$targets = @(
  $keyPath,
  $requestPath,
  $extensionPath,
  $certificatePath
)

if (-not $SkipPfx) {
  $targets += $pfxPath
}

if (-not (Test-Path -LiteralPath $opensslPath)) {
  throw "OpenSSL was not found: $opensslPath"
}

foreach ($requiredPath in @($caCertificatePath, $caKeyPath)) {
  if (-not (Test-Path -LiteralPath $requiredPath)) {
    throw "Required CA file was not found: $requiredPath"
  }
}

$existingTargets = $targets | Where-Object {
  Test-Path -LiteralPath $_
}

if ($existingTargets.Count -gt 0) {
  if (-not $Renew) {
    throw "Certificate files already exist for CN=$Username. Use -Renew to archive them before issuing a replacement."
  }

  $archiveRoot = Join-Path $certificateDirectory 'archive'
  $archiveDirectory = Join-Path `
    $archiveRoot `
    "$Username-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
  New-Item -ItemType Directory -Path $archiveDirectory -Force | Out-Null

  foreach ($existingTarget in $existingTargets) {
    Move-Item `
      -LiteralPath $existingTarget `
      -Destination (Join-Path $archiveDirectory (Split-Path -Leaf $existingTarget))
  }

  Write-Output "Previous certificate material archived: $archiveDirectory"
}

[IO.File]::WriteAllText(
  $extensionPath,
  @'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
'@,
  [Text.UTF8Encoding]::new($false)
)

& $opensslPath genrsa -out $keyPath 2048

if ($LASTEXITCODE -ne 0) {
  throw 'Failed to generate the client private key.'
}

& $opensslPath req -new -sha256 -key $keyPath -subj "/CN=$Username" -out $requestPath

if ($LASTEXITCODE -ne 0) {
  throw 'Failed to generate the certificate request.'
}

$signArguments = @(
  'x509',
  '-req',
  '-sha256',
  '-in',
  $requestPath,
  '-CA',
  $caCertificatePath,
  '-CAkey',
  $caKeyPath,
  '-days',
  [string]$ValidityDays,
  '-extfile',
  $extensionPath,
  '-out',
  $certificatePath
)

if (Test-Path -LiteralPath $caSerialPath) {
  $signArguments += @('-CAserial', $caSerialPath)
} else {
  $signArguments += '-CAcreateserial'
}

& $opensslPath @signArguments

if ($LASTEXITCODE -ne 0) {
  throw 'Failed to sign the client certificate.'
}

if (-not $SkipPfx) {
  Write-Output 'OpenSSL will now ask for a new PFX export password.'
  & $opensslPath pkcs12 -export -out $pfxPath -inkey $keyPath -in $certificatePath -certfile $caCertificatePath -name $Username

  if ($LASTEXITCODE -ne 0) {
    throw 'Failed to export the client certificate to PFX.'
  }
}

Write-Output "Client certificate created: $certificatePath"
Write-Output "Certificate validity: $ValidityDays days"

if ($SkipPfx) {
  Write-Output 'PFX export skipped. The PEM certificate is intended for automated API testing only.'
} else {
  Write-Output "Client PFX created: $pfxPath"
  Write-Output 'Import the PFX into Cert:\CurrentUser\My before browser testing.'
}
