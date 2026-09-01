param(
  [string]$EnvironmentPath
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $projectRoot 'operations\common.ps1')

if (-not $EnvironmentPath) {
  $EnvironmentPath = Join-Path $projectRoot 'backend\.env'
}

$resolvedEnvironmentPath = (Resolve-Path -LiteralPath $EnvironmentPath).Path
$psqlPath = 'C:\Program Files\PostgreSQL\18\bin\psql.exe'

if (-not (Test-Path -LiteralPath $psqlPath)) {
  throw "psql was not found: $psqlPath"
}

$previousPgPassword = $env:PGPASSWORD

function Get-SqlMigrationChecksums {
  param(
    [Parameter(Mandatory)]
    [string]$Path
  )

  $rawChecksum = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
  $content = [System.IO.File]::ReadAllText($Path)
  $normalizedContent = $content -replace "`r`n|`r", "`n"
  $utf8WithoutBom = New-Object System.Text.UTF8Encoding($false)
  $sha256 = [System.Security.Cryptography.SHA256]::Create()

  try {
    $lfChecksum = [System.BitConverter]::ToString(
      $sha256.ComputeHash($utf8WithoutBom.GetBytes($normalizedContent))
    ).Replace('-', '').ToLowerInvariant()

    $sha256.Initialize()
    $crlfContent = $normalizedContent -replace "`n", "`r`n"
    $crlfChecksum = [System.BitConverter]::ToString(
      $sha256.ComputeHash($utf8WithoutBom.GetBytes($crlfContent))
    ).Replace('-', '').ToLowerInvariant()
  } finally {
    $sha256.Dispose()
  }

  return [pscustomobject]@{
    Canonical = $lfChecksum
    Compatible = @($rawChecksum, $lfChecksum, $crlfChecksum) | Select-Object -Unique
  }
}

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

$settings = Import-EnvironmentSettings -Path $resolvedEnvironmentPath
Set-LibpqTlsEnvironment -Settings $settings

try {
  $env:PGPASSWORD = [Environment]::GetEnvironmentVariable('PGPASSWORD', 'Process')

  $connectionArguments = @(
    '-v', 'ON_ERROR_STOP=1',
    '-h', $env:PGHOST,
    '-p', $env:PGPORT,
    '-U', $env:PGUSER,
    '-d', $env:PGDATABASE,
    '-X'
  )

  & $psqlPath `
    @connectionArguments `
    -c @'
CREATE TABLE IF NOT EXISTS schema_migrations (
  version varchar(255) PRIMARY KEY,
  checksum_sha256 char(64) NOT NULL,
  applied_at timestamptz NOT NULL DEFAULT now()
);
'@

  if ($LASTEXITCODE -ne 0) {
    throw "Schema migration registry initialization failed with exit code $LASTEXITCODE."
  }

  $migrationFiles = @(
    Get-ChildItem -LiteralPath (Join-Path $projectRoot 'database') -File |
      Where-Object { $_.Name -match '^\d{3}-.+\.sql$' } |
      Sort-Object Name
  )

  if ($migrationFiles.Count -eq 0) {
    throw 'No numbered SQL migration files were found.'
  }

  foreach ($migrationFile in $migrationFiles) {
    $version = [System.IO.Path]::GetFileNameWithoutExtension($migrationFile.Name)

    if ($version -notmatch '^\d{3}-[A-Za-z0-9._-]+$') {
      throw "Unsafe migration version derived from file name: $version"
    }

    $checksumInfo = Get-SqlMigrationChecksums -Path $migrationFile.FullName
    $checksum = $checksumInfo.Canonical
    $existingChecksumOutput = @(
      & $psqlPath `
        @connectionArguments `
        --tuples-only `
        --no-align `
        --quiet `
        --command "SELECT checksum_sha256 FROM schema_migrations WHERE version = '$version';"
    )

    if ($LASTEXITCODE -ne 0) {
      throw "Could not read migration state for $version."
    }

    $existingChecksum = (
      $existingChecksumOutput |
        Where-Object { $_ -and $_.Trim() } |
        Select-Object -Last 1
    )

    if ($existingChecksum) {
      $existingChecksum = $existingChecksum.Trim().ToLowerInvariant()

      if ($existingChecksum -notin $checksumInfo.Compatible) {
        throw "Migration checksum mismatch for $version. Create a new numbered migration instead of editing an applied file."
      }

      Write-Output "Migration already applied: $version"
      continue
    }

    Write-Output "Applying migration: $version"
    & $psqlPath @connectionArguments -f $migrationFile.FullName

    if ($LASTEXITCODE -ne 0) {
      throw "Migration $version failed with exit code $LASTEXITCODE."
    }

    & $psqlPath `
      @connectionArguments `
      --quiet `
      --command "INSERT INTO schema_migrations (version, checksum_sha256) VALUES ('$version', '$checksum');"

    if ($LASTEXITCODE -ne 0) {
      throw "Migration $version was applied but could not be registered."
    }

    Write-Output "Migration registered: $version"
  }

  Write-Output "Database schema is up to date: $($env:PGDATABASE)"
} finally {
  if ($null -eq $previousPgPassword) {
    Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
  } else {
    $env:PGPASSWORD = $previousPgPassword
  }
}
