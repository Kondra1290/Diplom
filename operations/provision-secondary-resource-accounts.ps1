[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$backendRoot = Join-Path $projectRoot 'backend'
. (Join-Path $PSScriptRoot 'common.ps1')
$environmentSettings = Import-EnvironmentSettings -Path (Join-Path $backendRoot '.env')
$postgresTargetUrl = "postgresql://$($environmentSettings.POSTGRES_RESOURCE_HOST):$($environmentSettings.POSTGRES_RESOURCE_PORT)/protected_resource_demo/"
$provisionReferenceScript = Join-Path $backendRoot 'scripts\provision-credential-reference.mjs'
$verifyGrafanaScript = Join-Path $PSScriptRoot 'verify-privileged-target-accounts.mjs'
$psqlPath = 'C:\Program Files\PostgreSQL\18\bin\psql.exe'
$temporaryRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$temporaryDirectory = Join-Path $temporaryRoot "password-manager-privileged-tests-$([Guid]::NewGuid().ToString('N'))"

function ConvertFrom-ProtectedString {
  param([Parameter(Mandatory)][Security.SecureString]$Value)
  $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
  try {
    return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
  } finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
  }
}

function Write-SecretFile {
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Username,
    [Parameter(Mandatory)][string]$Password
  )
  $json = @{ username = $Username; password = $Password } | ConvertTo-Json -Compress
  try {
    [IO.File]::WriteAllText($Path, $json, [Text.UTF8Encoding]::new($false))
  } finally {
    $json = $null
  }
}

function Register-CredentialReference {
  param(
    [Parameter(Mandatory)][string]$Label,
    [Parameter(Mandatory)][string]$ConnectorType,
    [Parameter(Mandatory)][string]$TargetUrl,
    [Parameter(Mandatory)][string]$SecretFile
  )
  Push-Location $backendRoot
  try {
    & (Get-Command node.exe).Source $provisionReferenceScript --label $Label --connector-type $ConnectorType --target-url $TargetUrl --replace-existing --secret "root=$SecretFile"
    if ($LASTEXITCODE -ne 0) {
      throw "Credential reference provisioning failed with exit code $LASTEXITCODE."
    }
  } finally {
    Pop-Location
  }
}

function Test-PostgresSuperuser {
  param(
    [Parameter(Mandatory)][string]$Username,
    [Parameter(Mandatory)][string]$Password
  )
  $previousPgPassword = $env:PGPASSWORD
  $previousErrorActionPreference = $ErrorActionPreference
  try {
    $env:PGPASSWORD = $Password
    $ErrorActionPreference = 'Continue'
    Set-LibpqTlsEnvironment -Settings $environmentSettings -Prefix 'POSTGRES_RESOURCE_SSL' -BaseDirectory $backendRoot
    $output = @(& $psqlPath -X -A -t -q -v ON_ERROR_STOP=1 -h $environmentSettings.POSTGRES_RESOURCE_HOST -p $environmentSettings.POSTGRES_RESOURCE_PORT -U $Username -d protected_resource_demo -c "SELECT CASE WHEN rolsuper THEN 'SUPERUSER_OK' ELSE 'NOT_SUPERUSER' END FROM pg_roles WHERE rolname = current_user;" 2>&1)
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
      throw "PostgreSQL rejected the supplied administrative credentials.`n$($output -join [Environment]::NewLine)"
    }
    if (-not ($output | Where-Object { $_.ToString().Trim() -eq 'SUPERUSER_OK' })) {
      throw "PostgreSQL role $Username is not a superuser."
    }
  } finally {
    $ErrorActionPreference = $previousErrorActionPreference
    if ($null -eq $previousPgPassword) {
      Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
    } else {
      $env:PGPASSWORD = $previousPgPassword
    }
  }
}

if (-not (Test-Path -LiteralPath $psqlPath)) {
  throw "psql was not found: $psqlPath"
}

$grafanaAdministratorUsername = Read-Host 'Grafana server administrator username [admin]'
if (-not $grafanaAdministratorUsername) {
  $grafanaAdministratorUsername = 'admin'
}
$grafanaAdministratorSecurePassword = Read-Host 'Grafana server administrator password' -AsSecureString
$postgresSuperuser = Read-Host 'PostgreSQL superuser [postgres]'
if (-not $postgresSuperuser) {
  $postgresSuperuser = 'postgres'
}
$postgresSuperuserSecurePassword = Read-Host "Password for PostgreSQL role $postgresSuperuser" -AsSecureString
$grafanaAdministratorPassword = ConvertFrom-ProtectedString $grafanaAdministratorSecurePassword
$postgresSuperuserPassword = ConvertFrom-ProtectedString $postgresSuperuserSecurePassword

if (-not $grafanaAdministratorPassword) {
  throw 'Grafana server administrator password cannot be empty.'
}
if (-not $postgresSuperuserPassword) {
  throw 'PostgreSQL superuser password cannot be empty.'
}

New-Item -ItemType Directory -Path $temporaryDirectory | Out-Null
try {
  $verificationPath = Join-Path $temporaryDirectory 'verification.json'
  $verification = @{
    grafana = @{
      targetUrl = 'https://192.168.56.11:8443/grafana/'
      username = $grafanaAdministratorUsername
      password = $grafanaAdministratorPassword
    }
  } | ConvertTo-Json -Depth 4 -Compress
  [IO.File]::WriteAllText($verificationPath, $verification, [Text.UTF8Encoding]::new($false))
  $verification = $null

  & (Get-Command node.exe).Source $verifyGrafanaScript --input-file $verificationPath
  if ($LASTEXITCODE -ne 0) {
    throw "Grafana administrator verification failed with exit code $LASTEXITCODE."
  }
  Test-PostgresSuperuser -Username $postgresSuperuser -Password $postgresSuperuserPassword

  $grafanaSecret = Join-Path $temporaryDirectory 'grafana-administrator.json'
  $postgresSecret = Join-Path $temporaryDirectory 'postgres-superuser.json'
  Write-SecretFile -Path $grafanaSecret -Username $grafanaAdministratorUsername -Password $grafanaAdministratorPassword
  Write-SecretFile -Path $postgresSecret -Username $postgresSuperuser -Password $postgresSuperuserPassword

  Register-CredentialReference -Label 'Grafana — административная тестовая учётная запись' -ConnectorType 'grafana_basic_proxy' -TargetUrl 'https://192.168.56.11:8443/grafana/' -SecretFile $grafanaSecret
  Register-CredentialReference -Label 'PostgreSQL — тестовая учётная запись суперпользователя' -ConnectorType 'postgres_broker' -TargetUrl $postgresTargetUrl -SecretFile $postgresSecret

  Write-Output 'Privileged Grafana and PostgreSQL credential references are ready.'
  Write-Output 'No target account was created: the supplied administrator and superuser accounts are used directly.'
  Write-Output 'Create the catalog resources manually and assign them only to a dedicated test user.'
  Write-Output 'The ordinary Grafana and PostgreSQL resources were not changed.'
} finally {
  $grafanaAdministratorPassword = $null
  $postgresSuperuserPassword = $null
  $resolvedTemporaryDirectory = [IO.Path]::GetFullPath($temporaryDirectory)
  if (
    $resolvedTemporaryDirectory.StartsWith($temporaryRoot, [StringComparison]::OrdinalIgnoreCase) -and
    (Split-Path -Leaf $resolvedTemporaryDirectory) -match '^password-manager-privileged-tests-[a-f0-9]{32}$' -and
    (Test-Path -LiteralPath $resolvedTemporaryDirectory)
  ) {
    Remove-Item -LiteralPath $resolvedTemporaryDirectory -Recurse -Force
  }
}
