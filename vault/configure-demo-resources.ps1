[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$configureScript = Join-Path $PSScriptRoot 'configure-resource.mjs'
$temporaryRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$temporaryDirectory = Join-Path $temporaryRoot "password-manager-demo-$([Guid]::NewGuid().ToString('N'))"

function ConvertFrom-ProtectedString {
  param([Parameter(Mandatory)][Security.SecureString]$Value)

  $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)

  try {
    return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
  } finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
  }
}

function Read-ResourceCredential {
  param(
    [Parameter(Mandatory)][string]$Resource,
    [Parameter(Mandatory)][string]$DefaultUsername
  )

  $username = Read-Host "$Resource username [$DefaultUsername]"

  if (-not $username) {
    $username = $DefaultUsername
  }

  $first = Read-Host "$Resource password" -AsSecureString
  $second = Read-Host "$Resource password again" -AsSecureString
  $firstPlain = ConvertFrom-ProtectedString $first
  $secondPlain = ConvertFrom-ProtectedString $second

  try {
    if (-not $firstPlain) {
      throw "$Resource password cannot be empty."
    }

    if ($firstPlain -cne $secondPlain) {
      throw "$Resource passwords do not match."
    }

    return [pscustomobject]@{
      Username = $username
      Password = $firstPlain
    }
  } finally {
    $secondPlain = $null
  }
}

function Write-SecretFile {
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][pscustomobject]$Credential
  )

  $json = @{
    username = $Credential.Username
    password = $Credential.Password
  } | ConvertTo-Json -Compress
  [IO.File]::WriteAllText($Path, $json, [Text.UTF8Encoding]::new($false))
}

New-Item -ItemType Directory -Path $temporaryDirectory | Out-Null

try {
  $testCredential = Read-ResourceCredential -Resource 'test-app' -DefaultUsername 'demo-test'
  $adminCredential = Read-ResourceCredential -Resource 'admin-panel' -DefaultUsername 'demo-admin'
  $testSecretPath = Join-Path $temporaryDirectory 'test-app.json'
  $adminSecretPath = Join-Path $temporaryDirectory 'admin-panel.json'
  Write-SecretFile -Path $testSecretPath -Credential $testCredential
  Write-SecretFile -Path $adminSecretPath -Credential $adminCredential

  Push-Location $projectRoot

  try {
    & (Get-Command node.exe).Source $configureScript --mount secret --path test-app --secret-file $testSecretPath --overwrite

    if ($LASTEXITCODE -ne 0) {
      throw "test-app Vault configuration failed with exit code $LASTEXITCODE."
    }

    & (Get-Command node.exe).Source $configureScript --mount secret --path admin-panel --secret-file $adminSecretPath --overwrite

    if ($LASTEXITCODE -ne 0) {
      throw "admin-panel Vault configuration failed with exit code $LASTEXITCODE."
    }
  } finally {
    Pop-Location
  }

  Write-Output 'Demo resource credentials were stored in Vault without printing their values.'
  Write-Output "Start the Ubuntu demo resource with usernames: $($testCredential.Username), $($adminCredential.Username)"
} finally {
  $testCredential = $null
  $adminCredential = $null
  $resolvedTemporaryDirectory = [IO.Path]::GetFullPath($temporaryDirectory)

  if (
    $resolvedTemporaryDirectory.StartsWith($temporaryRoot, [StringComparison]::OrdinalIgnoreCase) -and
    (Split-Path -Leaf $resolvedTemporaryDirectory) -match '^password-manager-demo-[a-f0-9]{32}$' -and
    (Test-Path -LiteralPath $resolvedTemporaryDirectory)
  ) {
    Remove-Item -LiteralPath $resolvedTemporaryDirectory -Recurse -Force
  }
}
