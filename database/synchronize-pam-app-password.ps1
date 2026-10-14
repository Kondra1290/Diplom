param(
  [Parameter(Mandatory)]
  [Security.SecureString]$PostgresSuperuserPassword,

  [string]$PostgresSuperuser = 'postgres',
  [string]$EnvironmentPath
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$backendRoot = Join-Path $projectRoot 'backend'
$psqlPath = 'C:\Program Files\PostgreSQL\18\bin\psql.exe'

if (-not $EnvironmentPath) {
  $EnvironmentPath = Join-Path $backendRoot '.env'
}

if (-not (Test-Path -LiteralPath $EnvironmentPath -PathType Leaf)) {
  throw "Backend environment file was not found: $EnvironmentPath"
}

if (-not (Test-Path -LiteralPath $psqlPath -PathType Leaf)) {
  throw "psql was not found: $psqlPath"
}

$resolvedEnvironmentPath = (Resolve-Path -LiteralPath $EnvironmentPath).Path
$environmentAcl = Get-Acl -LiteralPath $resolvedEnvironmentPath
$environmentOwnerSid = [Security.Principal.NTAccount]::new(
  $environmentAcl.Owner
).Translate([Security.Principal.SecurityIdentifier]).Value
$settings = @{}
$environmentLines = [Collections.Generic.List[string]]::new()

Get-Content -LiteralPath $resolvedEnvironmentPath | ForEach-Object {
  [void]$environmentLines.Add($_)
  if ($_ -match '^\s*([^#=\s]+)\s*=\s*(.*)\s*$') {
    $settings[$matches[1]] = $matches[2].Trim('"').Trim("'")
  }
}

foreach ($requiredName in @(
  'PGHOST',
  'PGPORT',
  'PGUSER',
  'PGPASSWORD',
  'PGDATABASE',
  'PGSSL_CA_PATH',
  'PGSSL_CERT_PATH',
  'PGSSL_KEY_PATH',
  'PGSSL_SERVER_NAME'
)) {
  if (-not $settings.ContainsKey($requiredName) -or -not $settings[$requiredName]) {
    throw "Required database setting is missing: $requiredName"
  }
}

if ($settings.PGUSER -ne 'password_manager_app') {
  throw "Refusing to rotate unexpected application role: $($settings.PGUSER)"
}

function Resolve-BackendPath {
  param([Parameter(Mandatory)][string]$Path)

  if ([IO.Path]::IsPathRooted($Path)) {
    return (Resolve-Path -LiteralPath $Path).Path
  }

  return (Resolve-Path -LiteralPath (Join-Path $backendRoot $Path)).Path
}

function ConvertTo-PlainText {
  param([Parameter(Mandatory)][Security.SecureString]$Value)

  $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
  try {
    return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
  } finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
  }
}

function ConvertTo-SqlLiteral {
  param([Parameter(Mandatory)][string]$Value)

  return "'$($Value.Replace("'", "''"))'"
}

function Invoke-PsqlStatement {
  param(
    [Parameter(Mandatory)][string]$Username,
    [Parameter(Mandatory)][string]$Database,
    [Parameter(Mandatory)][string]$Password,
    [Parameter(Mandatory)][string]$Statement
  )

  $previousPassword = $env:PGPASSWORD
  try {
    $env:PGPASSWORD = $Password
    $connection = "host=$($settings.PGSSL_SERVER_NAME) hostaddr=$($settings.PGHOST) port=$($settings.PGPORT) user=$Username dbname=$Database"
    $Statement | & $psqlPath -X -w $connection -v ON_ERROR_STOP=1 --quiet
    if ($LASTEXITCODE -ne 0) {
      throw "PostgreSQL command failed with exit code $LASTEXITCODE."
    }
  } finally {
    if ($null -eq $previousPassword) {
      Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
    } else {
      $env:PGPASSWORD = $previousPassword
    }
  }
}

function Protect-SensitiveFile {
  param([Parameter(Mandatory)][string]$Path)

  $grantArguments = @(
    "*$environmentOwnerSid`:(F)",
    '*S-1-5-18:(F)',
    '*S-1-5-32-544:(F)'
  )
  & icacls.exe $Path '/inheritance:r' '/grant:r' @grantArguments | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw "icacls failed to protect sensitive file with exit code ${LASTEXITCODE}: $Path"
  }
}

$previousTls = @{
  PGSSLMODE = $env:PGSSLMODE
  PGSSLROOTCERT = $env:PGSSLROOTCERT
  PGSSLCERT = $env:PGSSLCERT
  PGSSLKEY = $env:PGSSLKEY
}

$superuserPassword = ConvertTo-PlainText -Value $PostgresSuperuserPassword
$oldApplicationPassword = [string]$settings.PGPASSWORD
$randomBytes = New-Object byte[] 36
$randomNumberGenerator = [Security.Cryptography.RandomNumberGenerator]::Create()
$newApplicationPassword = $null
$databasePasswordChanged = $false
$environmentUpdated = $false

try {
  $randomNumberGenerator.GetBytes($randomBytes)
  $newApplicationPassword = [Convert]::ToBase64String($randomBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')

  $env:PGSSLMODE = 'verify-full'
  $env:PGSSLROOTCERT = Resolve-BackendPath -Path $settings.PGSSL_CA_PATH
  $env:PGSSLCERT = Resolve-BackendPath -Path $settings.PGSSL_CERT_PATH
  $env:PGSSLKEY = Resolve-BackendPath -Path $settings.PGSSL_KEY_PATH

  $roleName = $settings.PGUSER
  $newPasswordLiteral = ConvertTo-SqlLiteral -Value $newApplicationPassword
  Invoke-PsqlStatement `
    -Username $PostgresSuperuser `
    -Database 'postgres' `
    -Password $superuserPassword `
    -Statement "ALTER ROLE $roleName PASSWORD $newPasswordLiteral;"
  $databasePasswordChanged = $true

  Invoke-PsqlStatement `
    -Username $roleName `
    -Database $settings.PGDATABASE `
    -Password $newApplicationPassword `
    -Statement 'SELECT 1;'

  $timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
  $backupPath = Join-Path $backendRoot ".env.backup-$timestamp"
  Copy-Item -LiteralPath $resolvedEnvironmentPath -Destination $backupPath
  Protect-SensitiveFile -Path $backupPath

  $passwordPattern = '^PGPASSWORD='
  $passwordLineFound = $false
  for ($index = 0; $index -lt $environmentLines.Count; $index++) {
    if ($environmentLines[$index] -match $passwordPattern) {
      $environmentLines[$index] = "PGPASSWORD=$newApplicationPassword"
      $passwordLineFound = $true
      break
    }
  }
  if (-not $passwordLineFound) {
    throw 'PGPASSWORD disappeared from the environment file during synchronization.'
  }

  $temporaryPath = "$resolvedEnvironmentPath.tmp-$([Guid]::NewGuid().ToString('N'))"
  try {
    [IO.File]::WriteAllLines($temporaryPath, $environmentLines, [Text.UTF8Encoding]::new($false))
    Protect-SensitiveFile -Path $temporaryPath
    Move-Item -LiteralPath $temporaryPath -Destination $resolvedEnvironmentPath -Force
  } finally {
    if (Test-Path -LiteralPath $temporaryPath) {
      Remove-Item -LiteralPath $temporaryPath -Force
    }
  }
  $environmentUpdated = $true

  Write-Output "Environment backup created: $backupPath"
  Write-Output 'The password_manager_app password was rotated and synchronized successfully.'
  Write-Output 'The generated password was not printed.'
} catch {
  if ($databasePasswordChanged -and -not $environmentUpdated) {
    try {
      $oldPasswordLiteral = ConvertTo-SqlLiteral -Value $oldApplicationPassword
      Invoke-PsqlStatement `
        -Username $PostgresSuperuser `
        -Database 'postgres' `
        -Password $superuserPassword `
        -Statement "ALTER ROLE $($settings.PGUSER) PASSWORD $oldPasswordLiteral;"
    } catch {
      Write-Error 'Automatic rollback of the PostgreSQL application password failed. Manual recovery is required.'
    }
  }
  throw
} finally {
  $randomNumberGenerator.Dispose()
  [Array]::Clear($randomBytes, 0, $randomBytes.Length)
  $superuserPassword = $null
  $oldApplicationPassword = $null
  $newApplicationPassword = $null

  foreach ($name in $previousTls.Keys) {
    if ($null -eq $previousTls[$name]) {
      Remove-Item "Env:$name" -ErrorAction SilentlyContinue
    } else {
      Set-Item "Env:$name" $previousTls[$name]
    }
  }
}
