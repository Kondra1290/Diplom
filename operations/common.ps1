Set-StrictMode -Version Latest

$script:ProjectRoot = Split-Path -Parent $PSScriptRoot
$script:RuntimeDirectory = Join-Path $script:ProjectRoot 'backend\.temp\stack'
$script:LogDirectory = Join-Path $script:ProjectRoot 'backend\logs\stack'
$script:StatePath = Join-Path $script:RuntimeDirectory 'processes.json'

function Test-TcpPort {
  param(
    [Parameter(Mandatory)]
    [string]$HostName,

    [Parameter(Mandatory)]
    [int]$Port,

    [int]$TimeoutMilliseconds = 1500
  )

  $targets = if ($HostName -ieq 'localhost') {
    @('::1', '127.0.0.1')
  } else {
    @($HostName)
  }

  foreach ($target in $targets) {
    $address = $null
    $client = if ([System.Net.IPAddress]::TryParse($target, [ref]$address)) {
      # Preserve the address family for literal IPv4/IPv6 targets such as
      # localhost's ::1. A parameterless TcpClient is IPv4-only on Windows.
      [System.Net.Sockets.TcpClient]::new($address.AddressFamily)
    } else {
      # DNS names such as ldap.corp.test are resolved by BeginConnect.
      [System.Net.Sockets.TcpClient]::new()
    }

    try {
      $connection = $client.BeginConnect($target, $Port, $null, $null)

      if ($connection.AsyncWaitHandle.WaitOne($TimeoutMilliseconds)) {
        $client.EndConnect($connection)
        return $true
      }
    } catch {
      # Try the next resolved address.
    } finally {
      $client.Dispose()
    }
  }

  return $false
}

function Get-LdapRuntimeSettings {
  $backendRoot = Join-Path $script:ProjectRoot 'backend'
  $environmentPath = Join-Path $backendRoot '.env'
  $settings = Import-EnvironmentSettings -Path $environmentPath

  foreach ($requiredKey in @('LDAP_URL', 'LDAP_CA_PATH', 'LDAP_TLS_SERVER_NAME')) {
    if (-not $settings.ContainsKey($requiredKey) -or [string]::IsNullOrWhiteSpace($settings[$requiredKey])) {
      throw "Missing $requiredKey in $environmentPath."
    }
  }

  $caPath = $settings.LDAP_CA_PATH
  if (-not [IO.Path]::IsPathRooted($caPath)) {
    $caPath = Join-Path $backendRoot $caPath
  }

  return [pscustomobject]@{
    Url = $settings.LDAP_URL
    CaPath = $caPath
    ServerName = $settings.LDAP_TLS_SERVER_NAME
  }
}

function Get-PostgresRuntimeSettings {
  $environmentPath = Join-Path $script:ProjectRoot 'backend\.env'
  $settings = Import-EnvironmentSettings -Path $environmentPath

  foreach ($requiredKey in @('PGHOST', 'PGPORT')) {
    if (-not $settings.ContainsKey($requiredKey) -or [string]::IsNullOrWhiteSpace($settings[$requiredKey])) {
      throw "Missing $requiredKey in $environmentPath."
    }
  }

  return [pscustomobject]@{
    Host = $settings.PGHOST.Trim()
    Port = [int]$settings.PGPORT
  }
}

function Get-PostgresResourceRuntimeSettings {
  $environmentPath = Join-Path $script:ProjectRoot 'backend\.env'
  $settings = Import-EnvironmentSettings -Path $environmentPath

  foreach ($requiredKey in @('POSTGRES_RESOURCE_HOST', 'POSTGRES_RESOURCE_PORT')) {
    if (-not $settings.ContainsKey($requiredKey) -or [string]::IsNullOrWhiteSpace($settings[$requiredKey])) {
      throw "Missing $requiredKey in $environmentPath."
    }
  }

  return [pscustomobject]@{
    Host = $settings.POSTGRES_RESOURCE_HOST.Trim()
    Port = [int]$settings.POSTGRES_RESOURCE_PORT
  }
}

function Get-VaultRuntimeSettings {
  $backendRoot = Join-Path $script:ProjectRoot 'backend'
  $environmentPath = Join-Path $backendRoot '.env'
  $settings = Import-EnvironmentSettings -Path $environmentPath

  foreach ($requiredKey in @('VAULT_ADDR', 'VAULT_CA_PATH')) {
    if (-not $settings.ContainsKey($requiredKey) -or [string]::IsNullOrWhiteSpace($settings[$requiredKey])) {
      throw "Missing $requiredKey in $environmentPath."
    }
  }

  $uri = [Uri]$settings.VAULT_ADDR
  if ($uri.Scheme -ne 'https') {
    throw 'VAULT_ADDR must use HTTPS.'
  }

  $caPath = $settings.VAULT_CA_PATH
  if (-not [IO.Path]::IsPathRooted($caPath)) {
    $caPath = Join-Path $backendRoot $caPath
  }

  return [pscustomobject]@{
    Uri = $uri
    Host = $uri.Host
    Port = $uri.Port
    CaPath = $caPath
    IsLocal = $uri.Host.ToLowerInvariant() -in @('127.0.0.1', 'localhost', '::1')
  }
}

function Get-TargetRuntimeSettings {
  $environmentPath = Join-Path $script:ProjectRoot 'backend\.env'
  $settings = Import-EnvironmentSettings -Path $environmentPath
  $demoHealthUrl = if ($settings.ContainsKey('DEMO_RESOURCE_HEALTH_URL')) {
    $settings.DEMO_RESOURCE_HEALTH_URL.Trim()
  } else { 'https://192.168.56.11:8443/health/demo' }
  $grafanaHealthUrl = if ($settings.ContainsKey('GRAFANA_RESOURCE_HEALTH_URL')) {
    $settings.GRAFANA_RESOURCE_HEALTH_URL.Trim()
  } else { 'https://192.168.56.11:8443/health/grafana' }

  return [pscustomobject]@{
    DemoHealthUrl = $demoHealthUrl
    GrafanaHealthUrl = $grafanaHealthUrl
  }
}

function Test-LdapsEndpoint {
  param(
    [Parameter(Mandatory)]
    [string]$Uri,

    [Parameter(Mandatory)]
    [string]$CaPath,

    [Parameter(Mandatory)]
    [string]$ServerName
  )

  $checker = Join-Path $script:ProjectRoot 'operations\check-ldaps.mjs'
  $previousErrorActionPreference = $ErrorActionPreference

  try {
    $ErrorActionPreference = 'Continue'
    & (Get-Command node.exe).Source $checker $Uri $CaPath $ServerName 1>$null 2>$null
    $exitCode = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previousErrorActionPreference
  }

  return $exitCode -eq 0
}

function Wait-TcpPort {
  param(
    [Parameter(Mandatory)]
    [string]$HostName,

    [Parameter(Mandatory)]
    [int]$Port,

    [Parameter(Mandatory)]
    [string]$ServiceName,

    [int]$TimeoutSeconds = 30
  )

  $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)

  while ([DateTime]::UtcNow -lt $deadline) {
    if (Test-TcpPort -HostName $HostName -Port $Port) {
      return
    }

    Start-Sleep -Milliseconds 300
  }

  throw "$ServiceName did not start listening on ${HostName}:${Port} within $TimeoutSeconds seconds."
}

function Test-HttpEndpoint {
  param(
    [Parameter(Mandatory)]
    [string]$Uri,

    [int]$TimeoutSeconds = 5
  )

  try {
    $response = Invoke-WebRequest `
      -Uri $Uri `
      -Method Get `
      -TimeoutSec $TimeoutSeconds `
      -UseBasicParsing

    return $response.StatusCode -ge 200 -and $response.StatusCode -lt 300
  } catch {
    return $false
  }
}

function Test-TargetMtlsEndpoint {
  param(
    [Parameter(Mandatory)]
    [string]$Uri
  )

  $checker = Join-Path $script:ProjectRoot 'operations\check-target-mtls.mjs'
  $previousErrorActionPreference = $ErrorActionPreference

  try {
    $ErrorActionPreference = 'Continue'
    & (Get-Command node.exe).Source $checker $Uri 1>$null 2>$null
    $exitCode = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previousErrorActionPreference
  }

  return $exitCode -eq 0
}

function Get-StackServiceStatus {
  $targetSettings = Get-TargetRuntimeSettings
  try {
    $postgresSettings = Get-PostgresRuntimeSettings
    $postgresEndpoint = "$($postgresSettings.Host):$($postgresSettings.Port)"
    $postgresAvailable = Test-TcpPort -HostName $postgresSettings.Host -Port $postgresSettings.Port
  } catch {
    $postgresEndpoint = 'not configured'
    $postgresAvailable = $false
  }

  try {
    $postgresResourceSettings = Get-PostgresResourceRuntimeSettings
    $postgresResourceEndpoint = "$($postgresResourceSettings.Host):$($postgresResourceSettings.Port)"
    $postgresResourceAvailable = Test-TcpPort -HostName $postgresResourceSettings.Host -Port $postgresResourceSettings.Port
  } catch {
    $postgresResourceEndpoint = 'not configured'
    $postgresResourceAvailable = $false
  }

  try {
    $vaultSettings = Get-VaultRuntimeSettings
    $vaultEndpoint = "$($vaultSettings.Host):$($vaultSettings.Port)"
    $vaultAvailable = Test-TcpPort -HostName $vaultSettings.Host -Port $vaultSettings.Port
  } catch {
    $vaultEndpoint = 'not configured'
    $vaultAvailable = $false
  }

  try {
    $ldapSettings = Get-LdapRuntimeSettings
    $ldapUri = [Uri]$ldapSettings.Url
    $ldapEndpoint = "$($ldapUri.Host):$($ldapUri.Port)"
    $ldapAvailable = Test-LdapsEndpoint `
      -Uri $ldapSettings.Url `
      -CaPath $ldapSettings.CaPath `
      -ServerName $ldapSettings.ServerName
  } catch {
    $ldapEndpoint = 'not configured'
    $ldapAvailable = $false
  }

  $services = @(
    [pscustomobject]@{
      Service = 'PostgreSQL PAM'
      Endpoint = $postgresEndpoint
      Available = $postgresAvailable
    },
    [pscustomobject]@{
      Service = 'PostgreSQL target'
      Endpoint = $postgresResourceEndpoint
      Available = $postgresResourceAvailable
    },
    [pscustomobject]@{
      Service = 'OpenLDAP'
      Endpoint = $ldapEndpoint
      Available = $ldapAvailable
    },
    [pscustomobject]@{
      Service = 'Demo resource'
      Endpoint = $targetSettings.DemoHealthUrl
      Available = Test-TargetMtlsEndpoint -Uri $targetSettings.DemoHealthUrl
    },
    [pscustomobject]@{
      Service = 'Grafana'
      Endpoint = $targetSettings.GrafanaHealthUrl
      Available = Test-TargetMtlsEndpoint -Uri $targetSettings.GrafanaHealthUrl
    },
    [pscustomobject]@{
      Service = 'OPA'
      Endpoint = '127.0.0.1:8181'
      Available = Test-TcpPort -HostName '127.0.0.1' -Port 8181
    },
    [pscustomobject]@{
      Service = 'Vault'
      Endpoint = $vaultEndpoint
      Available = $vaultAvailable
    },
    [pscustomobject]@{
      Service = 'Backend'
      Endpoint = 'localhost:3000'
      Available = Test-TcpPort -HostName 'localhost' -Port 3000
    },
    [pscustomobject]@{
      Service = 'Frontend'
      Endpoint = 'localhost:5173'
      Available = Test-TcpPort -HostName 'localhost' -Port 5173
    },
    [pscustomobject]@{
      Service = 'Локальный агент доверенного рабочего места'
      Endpoint = 'localhost:3546 (HTTPS)'
      Available = Test-HttpEndpoint -Uri 'https://localhost:3546/health'
    }
  )

  try {
    $backendEnvironmentPath = Join-Path $script:ProjectRoot 'backend\.env'
    $backendSettings = Import-EnvironmentSettings -Path $backendEnvironmentPath
    $agentPort = 0

    $configuredAgentPort = $backendSettings.ENROLLMENT_AGENT_PORT

    if (
      [int]::TryParse($configuredAgentPort, [ref]$agentPort) -and
      $agentPort -gt 0
    ) {
      $services += [pscustomobject]@{
        Service = 'Служба регистрации аппаратных токенов'
        Endpoint = "localhost:$agentPort"
        Available = Test-TcpPort -HostName 'localhost' -Port $agentPort
      }
    }

    $deviceMtlsPort = 0
    if (
      [int]::TryParse($backendSettings.DEVICE_MTLS_PORT, [ref]$deviceMtlsPort) -and
      $deviceMtlsPort -gt 0
    ) {
      $services += [pscustomobject]@{
        Service = 'mTLS-контур доверенных рабочих мест'
        Endpoint = "localhost:$deviceMtlsPort"
        Available = Test-TcpPort -HostName 'localhost' -Port $deviceMtlsPort
      }
      $browserPortalPort = 3001
      $configuredBrowserPortalPort = 0
      if (
        [int]::TryParse(
          $backendSettings['TRUSTED_BROWSER_PORTAL_PORT'],
          [ref]$configuredBrowserPortalPort
        ) -and $configuredBrowserPortalPort -gt 0
      ) { $browserPortalPort = $configuredBrowserPortalPort }
      $services += [pscustomobject]@{
        Service = 'Портал приложения без браузерного mTLS'
        Endpoint = "localhost:$browserPortalPort"
        Available = Test-TcpPort -HostName 'localhost' -Port $browserPortalPort
      }
    }
  } catch {
    $services += [pscustomobject]@{
      Service = 'Служба регистрации аппаратных токенов'
      Endpoint = 'not configured'
      Available = $false
    }
  }

  return $services
}

function Read-StackState {
  if (-not (Test-Path -LiteralPath $script:StatePath)) {
    return $null
  }

  return Get-Content -LiteralPath $script:StatePath -Raw | ConvertFrom-Json
}

function Write-StackState {
  param(
    [Parameter(Mandatory)]
    [AllowEmptyCollection()]
    [object[]]$Processes,

    [Parameter(Mandatory)]
    [bool]$PostgreSqlStartedByScript,

    [ValidateSet('development', 'production')]
    [string]$Mode = 'development'
  )

  New-Item -ItemType Directory -Path $script:RuntimeDirectory -Force | Out-Null
  @{
    version = 2
    updatedAt = [DateTime]::UtcNow.ToString('o')
    mode = $Mode
    postgreSqlStartedByScript = $PostgreSqlStartedByScript
    processes = @($Processes)
  } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $script:StatePath -Encoding utf8
}

function Import-EnvironmentSettings {
  param(
    [Parameter(Mandatory)]
    [string]$Path
  )

  $settings = @{}

  Get-Content -LiteralPath $Path | ForEach-Object {
    if ($_ -match '^\s*([^#=\s]+)\s*=\s*(.*)\s*$') {
      $settings[$matches[1]] = $matches[2].Trim('"').Trim("'")
    }
  }

  return $settings
}

function Set-LibpqTlsEnvironment {
  param(
    [Parameter(Mandatory)]
    [hashtable]$Settings,

    [string]$Prefix = 'PGSSL',

    [string]$BaseDirectory = (Join-Path $script:ProjectRoot 'backend')
  )

  $modeKey = "${Prefix}_MODE"
  $mode = if ($Settings.ContainsKey($modeKey)) {
    $Settings[$modeKey].Trim().ToLowerInvariant()
  } else {
    'disable'
  }

  if ($mode -eq 'disable') {
    $env:PGSSLMODE = 'disable'
    foreach ($name in @('PGSSLROOTCERT', 'PGSSLCERT', 'PGSSLKEY')) {
      Remove-Item "Env:$name" -ErrorAction SilentlyContinue
    }
    return
  }

  if ($mode -ne 'verify-full') {
    throw "$modeKey must be disable or verify-full."
  }

  $pathMap = [ordered]@{
    "${Prefix}_CA_PATH" = 'PGSSLROOTCERT'
    "${Prefix}_CERT_PATH" = 'PGSSLCERT'
    "${Prefix}_KEY_PATH" = 'PGSSLKEY'
  }

  $resolved = @{}
  foreach ($entry in $pathMap.GetEnumerator()) {
    $configuredPath = if ($Settings.ContainsKey($entry.Key)) {
      $Settings[$entry.Key].Trim()
    } else {
      ''
    }

    if (-not $configuredPath) {
      if ($entry.Key -eq "${Prefix}_CA_PATH") {
        throw "$($entry.Key) is required for verify-full."
      }
      continue
    }

    $path = if ([IO.Path]::IsPathRooted($configuredPath)) {
      $configuredPath
    } else {
      Join-Path $BaseDirectory $configuredPath
    }

    $path = (Resolve-Path -LiteralPath $path).Path
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
      throw "$($entry.Key) file was not found: $path"
    }

    $resolved[$entry.Value] = $path
  }

  if ($resolved.ContainsKey('PGSSLCERT') -xor $resolved.ContainsKey('PGSSLKEY')) {
    throw "${Prefix}_CERT_PATH and ${Prefix}_KEY_PATH must be configured together."
  }

  $env:PGSSLMODE = 'verify-full'
  foreach ($entry in $resolved.GetEnumerator()) {
    [Environment]::SetEnvironmentVariable($entry.Key, $entry.Value, 'Process')
  }
}

function Repair-DuplicatePathEnvironmentVariable {
  $pathKeys = @(
    [Environment]::GetEnvironmentVariables().Keys |
      Where-Object { [string]$_ -ieq 'Path' }
  )

  if ($pathKeys.Count -le 1) {
    return
  }

  $pathValue = [Environment]::GetEnvironmentVariable(
    [string]$pathKeys[0],
    'Process'
  )

  foreach ($pathKey in $pathKeys) {
    [Environment]::SetEnvironmentVariable(
      [string]$pathKey,
      $null,
      'Process'
    )
  }

  [Environment]::SetEnvironmentVariable('Path', $pathValue, 'Process')
}
