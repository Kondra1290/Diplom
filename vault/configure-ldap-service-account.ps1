[CmdletBinding()]
param(
  [string]$BindDn = 'uid=pm-ldap-manager,ou=ServiceAccounts,dc=corp,dc=test'
)

$ErrorActionPreference = 'Stop'

if ($BindDn -match '^\s*cn=admin(?:,|$)') {
  throw 'cn=admin cannot be configured as the application LDAP management identity.'
}

$projectRoot = Split-Path -Parent $PSScriptRoot
$backendEnvironmentPath = Join-Path $projectRoot 'backend\.env'
$verifyCredentialScript = Join-Path $projectRoot 'backend\scripts\verify-ldap-management-credential.mjs'
$configureResourceScript = Join-Path $PSScriptRoot 'configure-resource.mjs'
$configureRotationRoleScript = Join-Path $PSScriptRoot 'configure-rotation-approle.mjs'
$temporaryDirectory = Join-Path ([IO.Path]::GetTempPath()) "password-manager-ldap-service-$([Guid]::NewGuid().ToString('N'))"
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

function Set-EnvironmentValue {
  param(
    [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Lines,
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][string]$Value
  )

  $filtered = @($Lines | Where-Object { $_ -notmatch "^$([Regex]::Escape($Name))=" })
  return @($filtered + "$Name=$Value")
}

try {
  $first = Read-Host "Current one-time password for $BindDn" -AsSecureString
  $second = Read-Host 'Service-account password again' -AsSecureString
  $firstPlain = ConvertFrom-ProtectedString $first
  $secondPlain = ConvertFrom-ProtectedString $second

  if (-not $firstPlain) {
    throw 'The service-account password cannot be empty.'
  }

  if ($firstPlain -cne $secondPlain) {
    throw 'Service-account passwords do not match.'
  }

  New-Item -ItemType Directory -Path $temporaryDirectory | Out-Null
  $secretPath = Join-Path $temporaryDirectory 'ldap-service-account.json'
  $secret = @{
    username = $BindDn
    password = $firstPlain
  } | ConvertTo-Json -Compress
  [IO.File]::WriteAllText($secretPath, $secret, [Text.UTF8Encoding]::new($false))

  Push-Location $projectRoot

  try {
    & (Get-Command node.exe).Source $verifyCredentialScript --secret-file $secretPath
    if ($LASTEXITCODE -ne 0) {
      throw "LDAP service-account verification failed with exit code $LASTEXITCODE. Vault was not changed."
    }

    & (Get-Command node.exe).Source $configureResourceScript --mount secret --path ldap-service-account --secret-file $secretPath --overwrite
    if ($LASTEXITCODE -ne 0) {
      throw "LDAP service-account Vault configuration failed with exit code $LASTEXITCODE."
    }

    & (Get-Command node.exe).Source $configureRotationRoleScript
    if ($LASTEXITCODE -ne 0) {
      throw "Vault rotation AppRole configuration failed with exit code $LASTEXITCODE."
    }
  } finally {
    Pop-Location
  }

  # configure-rotation-approle.mjs has already backed up .env before changing
  # its AppRole values. Reuse that transaction backup instead of creating a
  # second copy containing the newly activated SecretID.
  $lines = @(Get-Content -LiteralPath $backendEnvironmentPath)
  $lines = Set-EnvironmentValue -Lines $lines -Name 'LDAP_MANAGEMENT_BIND_DN' -Value $BindDn
  $lines = Set-EnvironmentValue -Lines $lines -Name 'LDAP_MANAGEMENT_VAULT_MOUNT' -Value 'secret'
  $lines = Set-EnvironmentValue -Lines $lines -Name 'LDAP_MANAGEMENT_VAULT_PATH' -Value 'ldap-service-account'
  $lines = Set-EnvironmentValue -Lines $lines -Name 'LDAP_MANAGEMENT_ROTATION_ENABLED' -Value 'true'
  $lines = Set-EnvironmentValue -Lines $lines -Name 'LDAP_MANAGEMENT_ROTATE_ON_STARTUP' -Value 'true'
  $lines = Set-EnvironmentValue -Lines $lines -Name 'LDAP_MANAGEMENT_ROTATION_INTERVAL_SECONDS' -Value '86400'
  [IO.File]::WriteAllLines($backendEnvironmentPath, $lines, [Text.UTF8Encoding]::new($false))

  Write-Output 'Restricted LDAP service-account credentials were stored in Vault.'
  Write-Output 'The backend read and rotation AppRoles were updated.'
  Write-Output 'The environment backup was created before the AppRole settings were changed.'
  Write-Output 'Restart backend. It will immediately replace the one-time password and then rotate it every 24 hours.'
} finally {
  $firstPlain = $null
  $secondPlain = $null
  $secret = $null
  if (Test-Path -LiteralPath $temporaryDirectory) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force
  }
}
