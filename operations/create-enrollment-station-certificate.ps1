[CmdletBinding()]
param(
  [ValidatePattern('^[a-zA-Z0-9._-]+$')]
  [string]$StationName = 'pam-enrollment-station-01',
  [ValidateRange(30, 825)]
  [int]$ValidityDays = 825
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$certificateDirectory = Join-Path $projectRoot 'backend\certs'
$opensslPath = 'C:\Program Files\Git\usr\bin\openssl.exe'
$caCertificatePath = Join-Path $certificateDirectory 'ca-cert.pem'
$caKeyPath = Join-Path $certificateDirectory 'ca-key.pem'
$caSerialPath = Join-Path $certificateDirectory 'ca-cert.srl'
$workingDirectory = Join-Path $env:TEMP "pam-enrollment-station-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $workingDirectory -Force | Out-Null

try {
  foreach ($path in @($opensslPath, $caCertificatePath, $caKeyPath)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
      throw "Required certificate file was not found: $path"
    }
  }
  $infPath = Join-Path $workingDirectory 'station.inf'
  $csrPath = Join-Path $workingDirectory 'station.csr'
  $extPath = Join-Path $workingDirectory 'station.ext'
  $certificatePath = Join-Path $certificateDirectory "$StationName-cert.pem"
  $inf = @"
[Version]
Signature="`$Windows NT`$"

[NewRequest]
Subject = "CN=$StationName"
KeyAlgorithm = RSA
KeyLength = 3072
HashAlgorithm = sha256
KeySpec = 1
KeyUsage = 0x80
MachineKeySet = FALSE
Exportable = FALSE
ProviderName = "Microsoft Software Key Storage Provider"
RequestType = PKCS10
FriendlyName = "Lightweight PAM Enrollment Station"

[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.2
"@
  [IO.File]::WriteAllText($infPath, $inf, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText(
    $extPath,
    "basicConstraints=CA:FALSE`nkeyUsage=digitalSignature`nextendedKeyUsage=clientAuth`n",
    [Text.UTF8Encoding]::new($false)
  )
  & certreq.exe -user -new $infPath $csrPath
  if ($LASTEXITCODE -ne 0) { throw 'Enrollment Station CSR creation failed.' }
  $arguments = @('x509','-req','-sha256','-in',$csrPath,'-CA',$caCertificatePath,'-CAkey',$caKeyPath,'-days',[string]$ValidityDays,'-extfile',$extPath,'-out',$certificatePath)
  if (Test-Path -LiteralPath $caSerialPath) { $arguments += @('-CAserial',$caSerialPath) } else { $arguments += '-CAcreateserial' }
  & $opensslPath @arguments
  if ($LASTEXITCODE -ne 0) { throw 'Project CA failed to sign the Enrollment Station certificate.' }
  & certreq.exe -user -accept $certificatePath
  if ($LASTEXITCODE -ne 0) { throw 'Windows failed to bind the Enrollment Station certificate.' }
  $issued = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certificatePath)
  $installed = Get-ChildItem Cert:\CurrentUser\My | Where-Object Thumbprint -eq $issued.Thumbprint | Select-Object -First 1
  if ($null -eq $installed -or -not $installed.HasPrivateKey) {
    throw 'Enrollment Station certificate was not installed with its non-exportable private key.'
  }
  Write-Output 'Enrollment Station certificate created with a non-exportable Windows KSP key.'
  Write-Output "Station name: $StationName"
  Write-Output "Certificate serial: $($installed.SerialNumber)"
  Write-Output "Certificate thumbprint: $($installed.Thumbprint)"
  Write-Output 'Register this serial in Console management -> Hardware tokens -> Enrollment Stations.'
} finally {
  if (Test-Path -LiteralPath $workingDirectory) {
    Remove-Item -LiteralPath $workingDirectory -Recurse -Force
  }
}
