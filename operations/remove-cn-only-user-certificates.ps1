[CmdletBinding()]
param(
  [switch]$RemoveFromCurrentUserStore
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$certificateRoot = [IO.Path]::GetFullPath(
  (Join-Path $projectRoot 'backend\certs')
)
$certificateRootPrefix = $certificateRoot + [IO.Path]::DirectorySeparatorChar

$administrator = [Security.Principal.WindowsPrincipal]::new(
  [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $administrator) {
  throw 'Run this cleanup from an elevated PowerShell window.'
}

function Assert-ChildPath {
  param([Parameter(Mandatory)][string]$Path)

  $resolved = [IO.Path]::GetFullPath($Path)
  if (-not $resolved.StartsWith(
    $certificateRootPrefix,
    [StringComparison]::OrdinalIgnoreCase
  )) {
    throw "Refusing to remove a path outside the certificate directory: $resolved"
  }
  return $resolved
}

$obsoleteFiles = @(
  'approver1-cert.pem',
  'approver1-key.pem',
  'approver1.pfx',
  'ivanov-54F016735EF4BDB6047A873FA0F51011B1406810-cert.pem',
  'ivanov.pfx',
  'ivanov.pfx.backup',
  'petrov-cert.pem',
  'petrov-key.pem',
  'petrov.pfx',
  'petrov.pfx.backup'
)

foreach ($relativePath in $obsoleteFiles) {
  $path = Assert-ChildPath (Join-Path $certificateRoot $relativePath)
  if (Test-Path -LiteralPath $path -PathType Leaf) {
    Remove-Item -LiteralPath $path -Force
    Write-Output "Removed obsolete CN-only artifact: $relativePath"
  }
}

$testingArchive = Assert-ChildPath (
  Join-Path $certificateRoot 'testing\archive'
)
if (Test-Path -LiteralPath $testingArchive -PathType Container) {
  Remove-Item -LiteralPath $testingArchive -Recurse -Force
  Write-Output 'Removed archived exportable testing certificates.'
}

if ($RemoveFromCurrentUserStore) {
  $store = [Security.Cryptography.X509Certificates.X509Store]::new(
    [Security.Cryptography.X509Certificates.StoreName]::My,
    [Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
  )
  try {
    $store.Open(
      [Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite
    )
    $obsolete = @(
      $store.Certificates | Where-Object {
        $isProjectUserCertificate =
          $_.Issuer -match '^CN=Password Manager (?:Development|Testing) CA' -and
          $_.EnhancedKeyUsageList.ObjectId.Value -contains '1.3.6.1.5.5.7.3.2'
        $san = $_.Extensions |
          Where-Object { $_.Oid.Value -eq '2.5.29.17' } |
          ForEach-Object { $_.Format($false) }
        $isProjectUserCertificate -and
          ($san -join ',') -notmatch 'URI:urn:pam:user:'
      }
    )
    foreach ($certificate in $obsolete) {
      $store.Remove($certificate)
      Write-Output "Removed CN-only certificate from CurrentUser store: $($certificate.Subject)"
    }
  } finally {
    $store.Close()
  }
}

Write-Output 'CN-only user certificate cleanup completed.'
