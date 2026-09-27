[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $projectRoot 'operations\common.ps1')
$environmentPath = Join-Path $projectRoot 'backend\.env'
$schemaPath = Join-Path $PSScriptRoot 'postgres-demo-schema.sql'
$jitSchemaPath = Join-Path $PSScriptRoot 'postgres-jit-executor.sql'
$migrationScript = Join-Path $PSScriptRoot 'apply-schema.ps1'
$vaultConfigureScript = Join-Path $projectRoot 'vault\configure-resource.mjs'
$psqlPath = 'C:\Program Files\PostgreSQL\18\bin\psql.exe'
$temporaryRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$temporaryDirectory = Join-Path $temporaryRoot "password-manager-postgres-demo-$([Guid]::NewGuid().ToString('N'))"

function ConvertFrom-ProtectedString {
  param([Parameter(Mandatory)][Security.SecureString]$Value)

  $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)

  try {
    return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
  } finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
  }
}

function New-RolePassword {
  $bytes = [byte[]]::new(32)
  $generator = [Security.Cryptography.RandomNumberGenerator]::Create()

  try {
    $generator.GetBytes($bytes)
    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', 'A').Replace('/', 'B')
  } finally {
    [Array]::Clear($bytes, 0, $bytes.Length)
    $generator.Dispose()
  }
}

function Invoke-PsqlInput {
  param(
    [Parameter(Mandatory)][string[]]$Arguments,
    [Parameter(Mandatory)][AllowEmptyString()][string]$InputText,
    [Parameter(Mandatory)][string]$Password,
    [switch]$AllowFailure
  )

  $previousPgPassword = $env:PGPASSWORD
  $previousErrorActionPreference = $ErrorActionPreference

  try {
    $env:PGPASSWORD = $Password
    # Windows PowerShell 5.1 exposes native stderr (including harmless psql
    # NOTICE messages) as ErrorRecord objects. The native exit code is the
    # authoritative success signal for this operation.
    $ErrorActionPreference = 'Continue'
    $output = @($InputText | & $psqlPath @Arguments 2>&1)
    $exitCode = $LASTEXITCODE
    $outputText = $output -join [Environment]::NewLine

    if ($exitCode -ne 0 -and -not $AllowFailure) {
      if ($outputText) {
        throw $outputText
      }

      throw "psql failed with exit code $exitCode."
    }

    return [pscustomobject]@{
      ExitCode = $exitCode
      Output = $outputText
      Error = if ($exitCode -eq 0) { '' } else { $outputText }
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

function Read-EnvironmentSettings {
  $settings = @{}

  Get-Content -LiteralPath $environmentPath | ForEach-Object {
    if ($_ -match '^\s*([^#=\s]+)\s*=\s*(.*)\s*$') {
      $settings[$matches[1]] = $matches[2].Trim('"').Trim("'")
    }
  }

  return $settings
}

function Write-VaultSecretFile {
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Username,
    [Parameter(Mandatory)][string]$Password
  )

  $json = @{ username = $Username; password = $Password } | ConvertTo-Json -Compress
  [IO.File]::WriteAllText($Path, $json, [Text.UTF8Encoding]::new($false))
}

if (-not (Test-Path -LiteralPath $psqlPath)) {
  throw "psql was not found: $psqlPath"
}

$superuser = Read-Host 'PostgreSQL superuser [postgres]'

if (-not $superuser) {
  $superuser = 'postgres'
}

$superuserSecurePassword = Read-Host "Password for PostgreSQL role $superuser" -AsSecureString
$superuserPassword = ConvertFrom-ProtectedString $superuserSecurePassword
$editorPassword = New-RolePassword
$readerPassword = New-RolePassword
$jitExecutorPassword = New-RolePassword
$settings = Read-EnvironmentSettings

foreach ($requiredSetting in @(
  'PGHOST',
  'PGPORT',
  'PGUSER',
  'PGPASSWORD',
  'PGDATABASE',
  'POSTGRES_RESOURCE_HOST',
  'POSTGRES_RESOURCE_PORT'
)) {
  if (-not $settings.ContainsKey($requiredSetting) -or -not $settings[$requiredSetting]) {
    throw "Required setting is missing: $requiredSetting"
  }
}

if ($settings['POSTGRES_RESOURCE_HOST'] -notmatch '^[A-Za-z0-9.-]+$') {
  throw 'POSTGRES_RESOURCE_HOST contains unsupported characters.'
}

if ($settings['POSTGRES_RESOURCE_PORT'] -notmatch '^\d{1,5}$' -or [int]$settings['POSTGRES_RESOURCE_PORT'] -gt 65535) {
  throw 'POSTGRES_RESOURCE_PORT must be a valid TCP port.'
}

$pamAuthority = "$($settings['PGHOST'].Trim().ToLowerInvariant()):$($settings['PGPORT'])"
$resourceAuthority = "$($settings['POSTGRES_RESOURCE_HOST'].Trim().ToLowerInvariant()):$($settings['POSTGRES_RESOURCE_PORT'])"
if ($pamAuthority -eq $resourceAuthority) {
  throw 'PAM database and protected PostgreSQL resource must use different host:port endpoints.'
}

$postgresResourceTarget = "postgresql://$($settings['POSTGRES_RESOURCE_HOST']):$($settings['POSTGRES_RESOURCE_PORT'])/protected_resource_demo"

New-Item -ItemType Directory -Path $temporaryDirectory | Out-Null

try {
  & $migrationScript -EnvironmentPath $environmentPath
  Set-LibpqTlsEnvironment -Settings $settings -Prefix 'POSTGRES_RESOURCE_SSL'

  $schema = Get-Content -LiteralPath $schemaPath -Raw
  $psqlInput = "\set editor_password $editorPassword`n\set reader_password $readerPassword`n$schema"
  $arguments = @(
    '-X', '-v', 'ON_ERROR_STOP=1',
    '-h', $settings['POSTGRES_RESOURCE_HOST'],
    '-p', $settings['POSTGRES_RESOURCE_PORT'],
    '-U', $superuser,
    '-d', 'postgres'
  )
  [void](Invoke-PsqlInput -Arguments $arguments -InputText $psqlInput -Password $superuserPassword)

  $jitSchema = Get-Content -LiteralPath $jitSchemaPath -Raw
  $jitInput = "\set jit_executor_password $jitExecutorPassword`n$jitSchema"
  [void](Invoke-PsqlInput -Arguments $arguments -InputText $jitInput -Password $superuserPassword)

  $editorSecretPath = Join-Path $temporaryDirectory 'petrov.json'
  $readerSecretPath = Join-Path $temporaryDirectory 'ivanov.json'
  $jitExecutorSecretPath = Join-Path $temporaryDirectory 'jit-executor.json'
  Write-VaultSecretFile -Path $editorSecretPath -Username 'pm_demo_editor' -Password $editorPassword
  Write-VaultSecretFile -Path $readerSecretPath -Username 'pm_demo_reader' -Password $readerPassword
  Write-VaultSecretFile -Path $jitExecutorSecretPath -Username 'pm_jit_executor' -Password $jitExecutorPassword

  Push-Location $projectRoot

  try {
    & (Get-Command node.exe).Source $vaultConfigureScript --mount secret --path postgres-demo/petrov --secret-file $editorSecretPath --overwrite

    if ($LASTEXITCODE -ne 0) {
      throw "Petrov PostgreSQL Vault configuration failed with exit code $LASTEXITCODE."
    }

    & (Get-Command node.exe).Source $vaultConfigureScript --mount secret --path postgres-demo/ivanov --secret-file $readerSecretPath --overwrite

    if ($LASTEXITCODE -ne 0) {
      throw "Ivanov PostgreSQL Vault configuration failed with exit code $LASTEXITCODE."
    }

    & (Get-Command node.exe).Source $vaultConfigureScript --mount secret --path postgres-demo/jit-manager --secret-file $jitExecutorSecretPath --overwrite

    if ($LASTEXITCODE -ne 0) {
      throw "PostgreSQL JIT executor Vault configuration failed with exit code $LASTEXITCODE."
    }
  } finally {
    Pop-Location
  }

  $editorCheck = Invoke-PsqlInput -Arguments @('-X', '-h', $settings['POSTGRES_RESOURCE_HOST'], '-p', $settings['POSTGRES_RESOURCE_PORT'], '-U', 'pm_demo_editor', '-d', 'protected_resource_demo', '-tAc', 'BEGIN; INSERT INTO demo.assets(name, description, status) VALUES (''Permission check'', ''Rolled back by setup'', ''test''); ROLLBACK; SELECT current_user;') -InputText '' -Password $editorPassword
  $editorDdlCheck = Invoke-PsqlInput -Arguments @('-X', '-v', 'ON_ERROR_STOP=1', '-h', $settings['POSTGRES_RESOURCE_HOST'], '-p', $settings['POSTGRES_RESOURCE_PORT'], '-U', 'pm_demo_editor', '-d', 'protected_resource_demo', '-tAc', 'BEGIN; CREATE TABLE demo.pm_console_permission_check(id integer); CREATE VIEW demo.pm_console_permission_check_view AS SELECT id FROM demo.pm_console_permission_check; DROP VIEW demo.pm_console_permission_check_view; DROP TABLE demo.pm_console_permission_check; ROLLBACK;') -InputText '' -Password $editorPassword
  $readerCheck = Invoke-PsqlInput -Arguments @('-X', '-h', $settings['POSTGRES_RESOURCE_HOST'], '-p', $settings['POSTGRES_RESOURCE_PORT'], '-U', 'pm_demo_reader', '-d', 'protected_resource_demo', '-tAc', 'SELECT count(*) FROM demo.assets;') -InputText '' -Password $readerPassword
  $readerWriteCheck = Invoke-PsqlInput -Arguments @('-X', '-v', 'ON_ERROR_STOP=1', '-h', $settings['POSTGRES_RESOURCE_HOST'], '-p', $settings['POSTGRES_RESOURCE_PORT'], '-U', 'pm_demo_reader', '-d', 'protected_resource_demo', '-c', "INSERT INTO demo.assets(name, description, status) VALUES ('Denied check', 'Must fail', 'test');") -InputText '' -Password $readerPassword -AllowFailure
  $readerDdlCheck = Invoke-PsqlInput -Arguments @('-X', '-v', 'ON_ERROR_STOP=1', '-h', $settings['POSTGRES_RESOURCE_HOST'], '-p', $settings['POSTGRES_RESOURCE_PORT'], '-U', 'pm_demo_reader', '-d', 'protected_resource_demo', '-c', 'CREATE TABLE demo.reader_must_not_create(id integer);') -InputText '' -Password $readerPassword -AllowFailure

  if ($editorCheck.ExitCode -ne 0 -or $editorDdlCheck.ExitCode -ne 0 -or $readerCheck.ExitCode -ne 0 -or $readerWriteCheck.ExitCode -eq 0 -or $readerDdlCheck.ExitCode -eq 0) {
    throw 'PostgreSQL role verification failed.'
  }

  Set-LibpqTlsEnvironment -Settings $settings
  $activateArguments = @(
    '-X', '-v', 'ON_ERROR_STOP=1',
    '-h', $settings['PGHOST'],
    '-p', $settings['PGPORT'],
    '-U', $settings['PGUSER'],
    '-d', $settings['PGDATABASE'],
    '-c', "UPDATE resources SET target_url = '$postgresResourceTarget', active = true, updated_at = now() WHERE code = 'postgres-demo'; UPDATE resources SET target_url = '$postgresResourceTarget', updated_at = now() WHERE code = 'postgres-superuser-test'; UPDATE credential_references SET target_url = '$postgresResourceTarget', updated_at = now() WHERE id IN (SELECT credential_reference_id FROM resources WHERE code IN ('postgres-demo', 'postgres-superuser-test'));"
  )
  [void](Invoke-PsqlInput -Arguments $activateArguments -InputText '' -Password $settings['PGPASSWORD'])

  Write-Output 'PostgreSQL demonstration database is ready.'
  Write-Output 'Petrov: DML and schema-scoped DDL. Ivanov: read only.'
  Write-Output 'Role passwords were generated automatically, stored only in Vault, and were not printed.'
  Write-Output 'Restart backend and refresh the user page to see the PostgreSQL resource.'
} finally {
  $superuserPassword = $null
  $editorPassword = $null
  $readerPassword = $null
  $jitExecutorPassword = $null
  $psqlInput = $null
  $schema = $null
  $jitSchema = $null
  $jitInput = $null
  $resolvedTemporaryDirectory = [IO.Path]::GetFullPath($temporaryDirectory)

  if (
    $resolvedTemporaryDirectory.StartsWith($temporaryRoot, [StringComparison]::OrdinalIgnoreCase) -and
    (Split-Path -Leaf $resolvedTemporaryDirectory) -match '^password-manager-postgres-demo-[a-f0-9]{32}$' -and
    (Test-Path -LiteralPath $resolvedTemporaryDirectory)
  ) {
    Remove-Item -LiteralPath $resolvedTemporaryDirectory -Recurse -Force
  }
}
