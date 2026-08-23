param(
  [Parameter(Mandatory)]
  [ValidateLength(2, 255)]
  [string]$Label,
  [Parameter(Mandatory)]
  [ValidateSet('http_basic', 'demo_cookie_proxy', 'grafana_basic_proxy', 'postgres_broker')]
  [string]$ConnectorType,
  [Parameter(Mandatory)]
  [ValidatePattern('^(https|postgresql)://')]
  [string]$TargetUrl
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$temporaryRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$temporaryDirectory = Join-Path $temporaryRoot "password-manager-credential-$([Guid]::NewGuid().ToString('N'))"
$username = $null
$passwordPlain = $null
$passwordAgainPlain = $null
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
  $username = Read-Host 'Service account username'

  if (-not $username) {
    throw 'Username cannot be empty.'
  }

  $password = Read-Host 'Service account password' -AsSecureString
  $passwordAgain = Read-Host 'Repeat the password' -AsSecureString
  $passwordPlain = ConvertFrom-ProtectedString $password
  $passwordAgainPlain = ConvertFrom-ProtectedString $passwordAgain

  if (-not $passwordPlain) {
    throw 'Password cannot be empty.'
  }

  if ($passwordPlain -cne $passwordAgainPlain) {
    throw 'Passwords do not match.'
  }

  New-Item -ItemType Directory -Path $temporaryDirectory | Out-Null
  $secretFile = Join-Path $temporaryDirectory 'credential.json'
  $secret = @{ username = $username; password = $passwordPlain } | ConvertTo-Json -Compress
  [IO.File]::WriteAllText($secretFile, $secret, [Text.UTF8Encoding]::new($false))

  Push-Location (Join-Path $projectRoot 'backend')

  try {
    & (Get-Command node.exe).Source `
      '.\scripts\provision-credential-reference.mjs' `
      --label $Label `
      --connector-type $ConnectorType `
      --target-url $TargetUrl `
      --secret-file $secretFile

    if ($LASTEXITCODE -ne 0) {
      throw "Credential provisioning failed with exit code $LASTEXITCODE."
    }
  } finally {
    Pop-Location
  }
} finally {
  $username = $null
  $passwordPlain = $null
  $passwordAgainPlain = $null
  $secret = $null

  if (
    (Test-Path -LiteralPath $temporaryDirectory) -and
    $temporaryDirectory.StartsWith($temporaryRoot, [StringComparison]::OrdinalIgnoreCase) -and
    (Split-Path -Leaf $temporaryDirectory) -match '^password-manager-credential-[a-f0-9]{32}$'
  ) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force
  }
}
