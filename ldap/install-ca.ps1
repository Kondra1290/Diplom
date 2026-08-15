param(
  [Parameter(Mandatory = $true)]
  [string]$CaCertificatePath
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$source = Resolve-Path -LiteralPath $CaCertificatePath
$target = Join-Path $projectRoot 'backend\certs\ldap-ca-cert.pem'
$environmentPath = Join-Path $projectRoot 'backend\.env'
$backupTimestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$environmentBackupPath = Join-Path `
  -Path $projectRoot `
  -ChildPath "backend\.env.backup-$backupTimestamp"

$certificateText = Get-Content -LiteralPath $source.Path -Raw

if ($certificateText -notmatch '-----BEGIN CERTIFICATE-----') {
  throw 'The LDAP CA certificate must be PEM encoded.'
}

$certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
  $source.Path
)
$basicConstraintsExtension = $certificate.Extensions |
  Where-Object { $_.Oid.Value -eq '2.5.29.19' } |
  Select-Object -First 1

if (-not $basicConstraintsExtension) {
  throw 'The supplied certificate has no basic constraints extension.'
}

$basicConstraints =
  [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new()
$basicConstraints.CopyFrom($basicConstraintsExtension)

if (-not $basicConstraints.CertificateAuthority) {
  throw 'The supplied certificate is not a CA certificate.'
}

Copy-Item -LiteralPath $source.Path -Destination $target -Force
Copy-Item -LiteralPath $environmentPath -Destination $environmentBackupPath

$lines = [Collections.Generic.List[string]](
  Get-Content -LiteralPath $environmentPath
)

for ($index = $lines.Count - 1; $index -ge 0; $index--) {
  if (
    $lines[$index] -match '^LDAP_URL=' -or
    $lines[$index] -match '^LDAP_CA_PATH=' -or
    $lines[$index] -match '^LDAP_TLS_SERVER_NAME='
  ) {
    $lines.RemoveAt($index)
  }
}

$lines.Add('LDAP_URL=ldaps://ldap.corp.test:636')
$lines.Add('LDAP_CA_PATH=certs/ldap-ca-cert.pem')
$lines.Add('LDAP_TLS_SERVER_NAME=ldap.corp.test')

[IO.File]::WriteAllLines(
  $environmentPath,
  $lines,
  [Text.UTF8Encoding]::new($false)
)

Write-Output "Environment backup created: $environmentBackupPath"
Write-Output 'LDAP CA installed and backend configured for verified LDAPS.'
