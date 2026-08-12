[CmdletBinding()]
param(
  [string]$DefaultUsername = 'pm-broker-viewer'
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$configureScript = Join-Path $PSScriptRoot 'configure-resource.mjs'
$temporaryRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$temporaryDirectory = Join-Path $temporaryRoot "password-manager-grafana-$([Guid]::NewGuid().ToString('N'))"
$firstPlain = $null
$secondPlain = $null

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
  $username = Read-Host "Grafana username [$DefaultUsername]"

  if (-not $username) {
    $username = $DefaultUsername
  }

  $first = Read-Host 'Grafana password' -AsSecureString
  $second = Read-Host 'Grafana password again' -AsSecureString
  $firstPlain = ConvertFrom-ProtectedString $first
  $secondPlain = ConvertFrom-ProtectedString $second

  if (-not $firstPlain) {
    throw 'Grafana password cannot be empty.'
  }

  if ($firstPlain -cne $secondPlain) {
    throw 'Grafana passwords do not match.'
  }

  New-Item -ItemType Directory -Path $temporaryDirectory | Out-Null
  $secretPath = Join-Path $temporaryDirectory 'grafana.json'
  $secret = @{
    username = $username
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
      --path grafana `
      --secret-file $secretPath `
      --overwrite

    if ($LASTEXITCODE -ne 0) {
      throw "Grafana Vault configuration failed with exit code $LASTEXITCODE."
    }
  } finally {
    Pop-Location
  }

  Write-Output 'Grafana credentials were stored in Vault.'
  Write-Output 'Credential verification will be performed by backend through the HTTPS/mTLS resource gateway when a session is created.'
  Write-Output 'The secret values were not printed and were not stored in PostgreSQL.'
  Write-Output 'Enable the grafana resource only after restarting OPA and backend.'
} finally {
  $firstPlain = $null
  $secondPlain = $null
  $secret = $null

  if (
    (Test-Path -LiteralPath $temporaryDirectory) -and
    $temporaryDirectory.StartsWith($temporaryRoot, [StringComparison]::OrdinalIgnoreCase) -and
    (Split-Path -Leaf $temporaryDirectory) -match '^password-manager-grafana-[a-f0-9]{32}$'
  ) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force
  }
}
