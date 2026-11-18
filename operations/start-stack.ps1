param(
  [switch]$SkipFrontend,
  [switch]$Production
)

$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

& (Join-Path $PSScriptRoot 'check-prerequisites.ps1') -SkipFrontend:$SkipFrontend

New-Item -ItemType Directory -Path $script:RuntimeDirectory -Force | Out-Null
New-Item -ItemType Directory -Path $script:LogDirectory -Force | Out-Null
Repair-DuplicatePathEnvironmentVariable

$backendRoot = Join-Path $script:ProjectRoot 'backend'
$frontendRoot = Join-Path $script:ProjectRoot 'frontend'
$databaseSettings = Get-PostgresRuntimeSettings
$resourceDatabaseSettings = Get-PostgresResourceRuntimeSettings
$targetSettings = Get-TargetRuntimeSettings

if ($Production) {
  Push-Location $backendRoot

  try {
    & npm.cmd run build

    if ($LASTEXITCODE -ne 0) {
      throw "Backend production build failed with exit code $LASTEXITCODE."
    }
  } finally {
    Pop-Location
  }

  if (-not $SkipFrontend) {
    Push-Location $frontendRoot

    try {
      & npm.cmd run build

      if ($LASTEXITCODE -ne 0) {
        throw "Frontend production build failed with exit code $LASTEXITCODE."
      }
    } finally {
      Pop-Location
    }
  }

  & (Join-Path $PSScriptRoot 'check-production-readiness.ps1')
}

$existingState = Read-StackState
$trackedProcesses = @()
$postgreSqlStartedByScript = $false

if ($existingState) {
  $postgreSqlStartedByScript = [bool]$existingState.postgreSqlStartedByScript

  foreach ($record in @($existingState.processes)) {
    $runningProcess = Get-Process -Id ([int]$record.processId) -ErrorAction SilentlyContinue

    if ($runningProcess -and $runningProcess.ProcessName -eq $record.processName) {
      $trackedProcesses += $record
    }
  }
}

function Start-TrackedProcess {
  param(
    [Parameter(Mandatory)]
    [string]$ServiceName,

    [Parameter(Mandatory)]
    [string]$FilePath,

    [Parameter(Mandatory)]
    [string[]]$ArgumentList,

    [Parameter(Mandatory)]
    [string]$WorkingDirectory,

    [Parameter(Mandatory)]
    [string]$ExpectedProcessName
  )

  $standardOutputPath = Join-Path $script:LogDirectory "$ServiceName.out.log"
  $standardErrorPath = Join-Path $script:LogDirectory "$ServiceName.err.log"
  $process = Start-Process `
    -FilePath $FilePath `
    -ArgumentList $ArgumentList `
    -WorkingDirectory $WorkingDirectory `
    -WindowStyle Hidden `
    -RedirectStandardOutput $standardOutputPath `
    -RedirectStandardError $standardErrorPath `
    -PassThru

  $script:trackedProcesses += [pscustomobject]@{
    service = $ServiceName
    processId = $process.Id
    processName = $ExpectedProcessName
    startedAt = [DateTime]::UtcNow.ToString('o')
  }
}

$databaseIsLocal = $databaseSettings.Host.Trim().ToLowerInvariant() -in @('127.0.0.1', 'localhost', '::1')

if ($databaseIsLocal) {
  $postgresqlService = Get-Service -Name 'postgresql-x64-18' -ErrorAction Stop

  if ($postgresqlService.Status -ne 'Running') {
    Start-Service -Name $postgresqlService.Name
    $postgreSqlStartedByScript = $true
  }
}

Wait-TcpPort -HostName $databaseSettings.Host -Port $databaseSettings.Port -ServiceName 'PostgreSQL PAM'
Wait-TcpPort -HostName $resourceDatabaseSettings.Host -Port $resourceDatabaseSettings.Port -ServiceName 'PostgreSQL protected resource'

$schemaScript = Join-Path $script:ProjectRoot 'database\apply-schema.ps1'
Write-Output 'Checking and applying PostgreSQL schema migrations before backend startup.'
& $schemaScript -EnvironmentPath (Join-Path $backendRoot '.env')
if ($LASTEXITCODE -ne 0) {
  throw "Database schema migration failed with exit code $LASTEXITCODE."
}

$ldapSettings = Get-LdapRuntimeSettings

if (-not (Test-LdapsEndpoint -Uri $ldapSettings.Url -CaPath $ldapSettings.CaPath -ServerName $ldapSettings.ServerName)) {
  throw "OpenLDAP LDAPS is unavailable or its certificate could not be verified at $($ldapSettings.Url). On Ubuntu Server run: sudo systemctl status slapd && sudo ss -lntp | grep ':636'"
}

if (-not (Test-TargetMtlsEndpoint -Uri $targetSettings.DemoHealthUrl)) {
  throw 'Brokered demo resource mTLS health check failed. On Ubuntu Desktop run: sudo systemctl start password-manager-demo. If the unit is not installed, run: sudo bash /media/sf_Diplom/demo-resource/install-systemd-service.sh'
}

if (-not (Test-TargetMtlsEndpoint -Uri $targetSettings.GrafanaHealthUrl)) {
  throw 'Grafana mTLS health check failed. Verify grafana-server on 127.0.0.1:3000 and the resource gateway on 8443.'
}

if (-not (Test-TcpPort -HostName '127.0.0.1' -Port 8181)) {
  $opaCaPath = Join-Path $script:ProjectRoot 'backend\certs\opa-ca-cert.pem'
  $opaServerCertificatePath = Join-Path $script:ProjectRoot 'backend\certs\opa-server-cert.pem'
  $opaServerKeyPath = Join-Path $script:ProjectRoot 'backend\certs\opa-server-key.pem'

  Start-TrackedProcess `
    -ServiceName 'opa' `
    -FilePath (Join-Path $script:ProjectRoot 'opa\opa.exe') `
    -ArgumentList @(
      'run',
      '--server',
      '--watch',
      '--addr=localhost:8181',
      '--authentication=tls',
      '--min-tls-version=1.2',
      "--tls-ca-cert-file=$opaCaPath",
      "--tls-cert-file=$opaServerCertificatePath",
      "--tls-private-key-file=$opaServerKeyPath",
      '.\opa\access.rego',
      '.\opa\access-data.json'
    ) `
    -WorkingDirectory $script:ProjectRoot `
    -ExpectedProcessName 'opa'
  Wait-TcpPort -HostName '127.0.0.1' -Port 8181 -ServiceName 'OPA'
}

try {
  $grafanaPolicyJson = & (Get-Command node.exe).Source (Join-Path $PSScriptRoot 'check-opa-mtls.mjs')

  if ($LASTEXITCODE -ne 0) {
    throw "OPA mTLS check failed with exit code $LASTEXITCODE."
  }

  $grafanaPolicy = $grafanaPolicyJson | ConvertFrom-Json
} catch {
  throw 'OPA is listening on port 8181 but its HTTPS/mTLS policy endpoint cannot be read. Stop the manually started OPA process and run project.ps1 Start again.'
}

if (-not $grafanaPolicy.result) {
  throw 'OPA is listening on port 8181 without opa/access-data.json. Stop the manually started OPA process and run project.ps1 Start again.'
}

$vaultSettings = Get-VaultRuntimeSettings

if ($vaultSettings.IsLocal -and -not (Test-TcpPort -HostName $vaultSettings.Host -Port $vaultSettings.Port)) {
  Start-TrackedProcess `
    -ServiceName 'vault' `
    -FilePath (Join-Path $script:ProjectRoot 'vault\vault.exe') `
    -ArgumentList @(
      'server',
      "-config=$(Join-Path $script:ProjectRoot 'vault\server.hcl')"
    ) `
    -WorkingDirectory $script:ProjectRoot `
    -ExpectedProcessName 'vault'
  Wait-TcpPort -HostName $vaultSettings.Host -Port $vaultSettings.Port -ServiceName 'Vault'
} elseif (-not $vaultSettings.IsLocal) {
  Wait-TcpPort -HostName $vaultSettings.Host -Port $vaultSettings.Port -ServiceName 'Remote Vault' -TimeoutSeconds 15
}

& (Get-Command node.exe).Source (Join-Path $script:ProjectRoot 'vault\unseal.mjs')

if ($LASTEXITCODE -ne 0) {
  throw "Vault unseal failed with exit code $LASTEXITCODE."
}

& (Get-Command node.exe).Source (Join-Path $script:ProjectRoot 'vault\configure-audit.mjs')

if ($LASTEXITCODE -ne 0) {
  throw "Vault audit configuration failed with exit code $LASTEXITCODE."
}

# Keep constrained PKI roles and the backend signing policy synchronized with
# the application version. This operation is idempotent and prevents a newly
# added certificate workflow from depending on a separate manual Vault step.
& (Get-Command node.exe).Source (Join-Path $script:ProjectRoot 'vault\configure-client-pki.mjs')

if ($LASTEXITCODE -ne 0) {
  throw "Vault client PKI configuration failed with exit code $LASTEXITCODE."
}

$commandProcessor = $env:ComSpec

if (-not (Test-TcpPort -HostName 'localhost' -Port 3000)) {
  $backendCommand = if ($Production) {
    'npm.cmd run start:prod'
  } else {
    # A Vault response-wrapping token is single-use. A watch supervisor would
    # respawn a child that can no longer unwrap the same token, so development
    # restarts are performed explicitly through project.ps1 Restart.
    'npm.cmd run start'
  }

  $wrappedJson = & (Get-Command node.exe).Source (Join-Path $script:ProjectRoot 'vault\issue-wrapped-approle-credentials.mjs')
  if ($LASTEXITCODE -ne 0) {
    throw "Issuing wrapped Vault AppRole credentials failed with exit code $LASTEXITCODE."
  }
  $wrapped = $wrappedJson | ConvertFrom-Json
  if (-not $wrapped.backend -or -not $wrapped.rotation) {
    throw 'Vault did not return both backend and rotation wrapping tokens.'
  }
  $env:VAULT_WRAPPED_SECRET_ID = [string]$wrapped.backend
  $env:VAULT_ROTATION_WRAPPED_SECRET_ID = [string]$wrapped.rotation
  try {
    Start-TrackedProcess `
      -ServiceName 'backend' `
      -FilePath $commandProcessor `
      -ArgumentList @(
        '/d',
        '/s',
        '/c',
        $backendCommand
      ) `
      -WorkingDirectory $backendRoot `
      -ExpectedProcessName 'cmd'
    Wait-TcpPort -HostName 'localhost' -Port 3000 -ServiceName 'Backend' -TimeoutSeconds 45

    $backendSettings = Import-EnvironmentSettings -Path (Join-Path $backendRoot '.env')
    $browserPortalPort = 3001
    $configuredBrowserPortalPort = 0
    if (
      [int]::TryParse(
        $backendSettings['TRUSTED_BROWSER_PORTAL_PORT'],
        [ref]$configuredBrowserPortalPort
      ) -and $configuredBrowserPortalPort -gt 0
    ) { $browserPortalPort = $configuredBrowserPortalPort }
    Wait-TcpPort `
      -HostName 'localhost' `
      -Port $browserPortalPort `
      -ServiceName 'Портал приложения без браузерного mTLS' `
      -TimeoutSeconds 45
    $agentPort = 0
    $configuredAgentPort = $backendSettings.ENROLLMENT_AGENT_PORT
    if (
      [int]::TryParse($configuredAgentPort, [ref]$agentPort) -and
      $agentPort -gt 0
    ) {
      Wait-TcpPort `
        -HostName 'localhost' `
        -Port $agentPort `
        -ServiceName 'Интерфейс службы регистрации аппаратных токенов' `
        -TimeoutSeconds 45
      if (-not (Test-HttpEndpoint -Uri "https://localhost:$agentPort/health")) {
        throw 'Интерфейс службы регистрации аппаратных токенов открыл порт, но не прошёл проверку готовности.'
      }
    }
  } finally {
    Remove-Item Env:VAULT_WRAPPED_SECRET_ID -ErrorAction SilentlyContinue
    Remove-Item Env:VAULT_ROTATION_WRAPPED_SECRET_ID -ErrorAction SilentlyContinue
    $wrapped = $null
    $wrappedJson = $null
  }
}

if (-not $SkipFrontend -and -not (Test-TcpPort -HostName 'localhost' -Port 5173)) {
  $frontendCommand = if ($Production) {
    'node.exe .\operations\serve-frontend.mjs'
  } else {
    'npm.cmd run dev'
  }

  Start-TrackedProcess `
    -ServiceName 'frontend' `
    -FilePath $commandProcessor `
    -ArgumentList @(
      '/d',
      '/s',
      '/c',
      $frontendCommand
    ) `
    -WorkingDirectory $(if ($Production) { $script:ProjectRoot } else { $frontendRoot }) `
    -ExpectedProcessName 'cmd'
  Wait-TcpPort -HostName 'localhost' -Port 5173 -ServiceName 'Frontend' -TimeoutSeconds 45
}

$backendSettings = Import-EnvironmentSettings -Path (Join-Path $backendRoot '.env')
$deviceMtlsPort = 3545
$configuredDeviceMtlsPort = 0
if (
  [int]::TryParse(
    $backendSettings['DEVICE_MTLS_PORT'],
    [ref]$configuredDeviceMtlsPort
  ) -and $configuredDeviceMtlsPort -gt 0
) { $deviceMtlsPort = $configuredDeviceMtlsPort }

$trustedWorkstationAgentPort = 3546
if (-not (Test-TcpPort -HostName '127.0.0.1' -Port $trustedWorkstationAgentPort)) {
  $localAgentServerCertificate = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
    Where-Object {
      $certificate = $_
      $serverAuth = @(
        $certificate.Extensions |
          Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } |
          ForEach-Object { $_.EnhancedKeyUsages } |
          Where-Object { $_.Value -eq '1.3.6.1.5.5.7.3.1' }
      ).Count -gt 0
      $san = $certificate.Extensions |
        Where-Object { $_.Oid.Value -eq '2.5.29.17' } |
        Select-Object -First 1
      $certificate.HasPrivateKey -and $certificate.NotAfter -gt (Get-Date) -and
        $serverAuth -and $san -and $san.Format($false) -match '(?i)localhost'
    } |
    Sort-Object NotAfter -Descending |
    Select-Object -First 1
  if (-not $localAgentServerCertificate) {
    throw 'Для локального HTTPS-агента не найден действующий ServerAuth-сертификат localhost в Cert:\CurrentUser\My.'
  }
  Start-TrackedProcess `
    -ServiceName 'trusted-workstation-agent' `
    -FilePath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') `
    -ArgumentList @(
      '-NoProfile',
      '-ExecutionPolicy', 'Bypass',
      '-File', (Join-Path $PSScriptRoot 'trusted-workstation-agent.ps1'),
      '-DeviceMtlsUrl', "https://localhost:$deviceMtlsPort/device-auth/start",
      '-Port', [string]$trustedWorkstationAgentPort,
      '-ServerCertificateThumbprint', [string]$localAgentServerCertificate.Thumbprint
    ) `
    -WorkingDirectory $script:ProjectRoot `
    -ExpectedProcessName 'powershell'
  Wait-TcpPort `
    -HostName '127.0.0.1' `
    -Port $trustedWorkstationAgentPort `
    -ServiceName 'Локальный агент доверенного рабочего места' `
    -TimeoutSeconds 15
  if (-not (Test-HttpEndpoint -Uri "https://localhost:$trustedWorkstationAgentPort/health")) {
    throw 'Локальный агент доверенного рабочего места открыл порт, но не прошёл проверку готовности.'
  }
}

Write-StackState `
  -Processes $trackedProcesses `
  -PostgreSqlStartedByScript $postgreSqlStartedByScript `
  -Mode $(if ($Production) { 'production' } else { 'development' })

if ($Production -and -not $SkipFrontend) {
  Push-Location $backendRoot

  try {
    & (Get-Command node.exe).Source '.\test\preflight.mjs'

    if ($LASTEXITCODE -ne 0) {
      throw "Production integration preflight failed with exit code $LASTEXITCODE."
    }
  } finally {
    Pop-Location
  }
}

Get-StackServiceStatus | Format-Table -AutoSize
Write-Output "Stack startup completed in $(if ($Production) { 'production' } else { 'development' }) mode. Runtime state: $script:StatePath"
