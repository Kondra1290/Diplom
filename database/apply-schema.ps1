param(
  [string]$EnvironmentPath = (Join-Path (Split-Path -Parent $PSScriptRoot) 'backend\.env')
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$resolvedEnvironmentPath = (Resolve-Path -LiteralPath $EnvironmentPath).Path
$psqlPath = 'C:\Program Files\PostgreSQL\18\bin\psql.exe'

if (-not (Test-Path -LiteralPath $psqlPath)) {
  throw "psql was not found: $psqlPath"
}

$previousPgPassword = $env:PGPASSWORD

Get-Content -LiteralPath $resolvedEnvironmentPath | ForEach-Object {
  if ($_ -match '^\s*([^#=\s]+)\s*=\s*(.*)\s*$') {
    $name = $matches[1]
    $value = $matches[2].Trim('"').Trim("'")
    [Environment]::SetEnvironmentVariable($name, $value, 'Process')
  }
}

foreach ($requiredVariable in @('PGHOST', 'PGPORT', 'PGUSER', 'PGPASSWORD', 'PGDATABASE')) {
  if (-not [Environment]::GetEnvironmentVariable($requiredVariable, 'Process')) {
    throw "Required database setting is missing: $requiredVariable"
  }
}

try {
  $env:PGPASSWORD = [Environment]::GetEnvironmentVariable('PGPASSWORD', 'Process')

  & $psqlPath `
    -v ON_ERROR_STOP=1 `
    -h $env:PGHOST `
    -p $env:PGPORT `
    -U $env:PGUSER `
    -d $env:PGDATABASE `
    -X `
    -f (Join-Path $projectRoot 'database\001-audit-schema.sql') `
    -f (Join-Path $projectRoot 'database\002-client-certificate-revocation.sql')

  if ($LASTEXITCODE -ne 0) {
    throw "Database schema application failed with exit code $LASTEXITCODE."
  }

  Write-Output "Database schema is up to date: $($env:PGDATABASE)"
} finally {
  if ($null -eq $previousPgPassword) {
    Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
  } else {
    $env:PGPASSWORD = $previousPgPassword
  }
}
