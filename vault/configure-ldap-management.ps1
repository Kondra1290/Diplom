[CmdletBinding()]
param(
  [string]$DefaultBindDn = 'cn=admin,dc=corp,dc=test'
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$configureScript = Join-Path $PSScriptRoot 'configure-resource.mjs'
$temporaryRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$temporaryDirectory = Join-Path $temporaryRoot "password-manager-ldap-$([Guid]::NewGuid().ToString('N'))"
$firstPlain = $null
$secondPlain = $null
$secret = $null

function ConvertFrom-ProtectedString {
  param([Parameter(Mandatory)][Security.SecureString]$Value)

  $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)

  try {
    return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
  } finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
  }
}

try {
  $bindDn = Read-Host "LDAP management bind DN [$DefaultBindDn]"

  if (-not $bindDn) {
    $bindDn = $DefaultBindDn
  }

  if ($bindDn.Length -gt 512 -or $bindDn -notmatch '^[A-Za-z][A-Za-z0-9-]*=.+,.+=.+') {
    throw 'LDAP management bind DN has an invalid format.'
  }

  $first = Read-Host 'LDAP management password' -AsSecureString
  $second = Read-Host 'LDAP management password again' -AsSecureString
  $firstPlain = ConvertFrom-ProtectedString $first
  $secondPlain = ConvertFrom-ProtectedString $second

  if (-not $firstPlain) {
    throw 'LDAP management password cannot be empty.'
  }

  if ($firstPlain -cne $secondPlain) {
    throw 'LDAP management passwords do not match.'
  }

  New-Item -ItemType Directory -Path $temporaryDirectory | Out-Null
  $secretPath = Join-Path $temporaryDirectory 'ldap-management.json'
  $secret = @{
    bindDn = $bindDn
    password = $firstPlain
  } | ConvertTo-Json -Compress
  [IO.File]::WriteAllText(
    $secretPath,
    $secret,
    [Text.UTF8Encoding]::new($false)
  )

  Push-Location $projectRoot

  try {
    & (Get-Command node.exe).Source `
      $configureScript `
      --mount secret `
      --path ldap-management `
      --secret-file $secretPath `
      --overwrite

    if ($LASTEXITCODE -ne 0) {
      throw "LDAP management Vault configuration failed with exit code $LASTEXITCODE."
    }
  } finally {
    Pop-Location
  }

  Write-Output 'LDAP management credentials were stored in Vault.'
  Write-Output 'The password was not printed and was not stored in PostgreSQL or .env.'
  Write-Output 'Restart backend before opening the user administration panel.'
} finally {
  $firstPlain = $null
  $secondPlain = $null
  $secret = $null
  $resolvedTemporaryDirectory = [IO.Path]::GetFullPath($temporaryDirectory)

  if (
    $resolvedTemporaryDirectory.StartsWith($temporaryRoot, [StringComparison]::OrdinalIgnoreCase) -and
    (Split-Path -Leaf $resolvedTemporaryDirectory) -match '^password-manager-ldap-[a-f0-9]{32}$' -and
    (Test-Path -LiteralPath $resolvedTemporaryDirectory)
  ) {
    Remove-Item -LiteralPath $resolvedTemporaryDirectory -Recurse -Force
  }
}
