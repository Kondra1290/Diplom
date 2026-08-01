[CmdletBinding()]
param(
  [string]$TargetUrl = 'http://192.168.56.11:3000/',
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
  $healthUrl = [Uri]::new([Uri]$TargetUrl, 'api/health')
  $health = Invoke-RestMethod -Uri $healthUrl -Method Get -TimeoutSec 5

  if ($health.database -ne 'ok') {
    throw 'Grafana health endpoint did not report database=ok.'
  }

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

  $basicValue = [Convert]::ToBase64String(
    [Text.Encoding]::UTF8.GetBytes("${username}:${firstPlain}")
  )
  $userUrl = [Uri]::new([Uri]$TargetUrl, 'api/user')
  $null = Invoke-RestMethod `
    -Uri $userUrl `
    -Method Get `
    -Headers @{ Authorization = "Basic $basicValue" } `
    -TimeoutSec 5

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

  Write-Output 'Grafana credentials were verified and stored in Vault.'
  Write-Output 'The secret values were not printed and were not stored in PostgreSQL.'
  Write-Output 'Enable the grafana resource only after restarting OPA and backend.'
} finally {
  $firstPlain = $null
  $secondPlain = $null
  $basicValue = $null
  $secret = $null

  if (
    (Test-Path -LiteralPath $temporaryDirectory) -and
    $temporaryDirectory.StartsWith($temporaryRoot, [StringComparison]::OrdinalIgnoreCase) -and
    (Split-Path -Leaf $temporaryDirectory) -match '^password-manager-grafana-[a-f0-9]{32}$'
  ) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force
  }
}
