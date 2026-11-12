[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)]
  [ValidateSet('Vault', 'OpenLDAP', 'Grafana', 'DemoConnector', 'ProjectPostgres', 'TargetPostgres', 'OPA', 'CheckpointReceiver')]
  [string]$Dependency,

  [ValidateSet('Instructions', 'Stop', 'Start')]
  [string]$Action = 'Instructions',

  [string]$RemoteHost,
  [string]$RemoteUser = 'kas',
  [switch]$Execute,
  [switch]$ConfirmIsolatedTestEnvironment
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$commands = @{
  Vault = @{ Stop = 'sudo systemctl stop vault'; Start = 'sudo systemctl start vault' }
  OpenLDAP = @{ Stop = 'sudo systemctl stop slapd'; Start = 'sudo systemctl start slapd' }
  Grafana = @{ Stop = 'sudo systemctl stop grafana-server'; Start = 'sudo systemctl start grafana-server' }
  DemoConnector = @{ Stop = 'sudo systemctl stop password-manager-demo'; Start = 'sudo systemctl start password-manager-demo' }
  ProjectPostgres = @{ Stop = 'sudo pg_ctlcluster 16 main stop'; Start = 'sudo pg_ctlcluster 16 main start' }
  TargetPostgres = @{ Stop = 'sudo pg_ctlcluster 16 target stop'; Start = 'sudo pg_ctlcluster 16 target start' }
}

if ($Dependency -in @('OPA', 'CheckpointReceiver')) {
  Write-Output "Automatic stop/start is intentionally unavailable for $Dependency because its process owner and placement are configuration-dependent."
  Write-Output 'Use a firewall rule or stop only the verified process, then run diagnostics and restore it before continuing.'
  exit 0
}

$selected = $commands[$Dependency]
if ($Action -eq 'Instructions') {
  Write-Output "Stop:  $($selected.Stop)"
  Write-Output "Start: $($selected.Start)"
  Write-Output 'After Stop: execute the related application request, refresh Diagnostics, verify fail-closed behavior and absence of residual sessions.'
  Write-Output 'Always execute Start before moving to the next dependency.'
  exit 0
}

$command = $selected[$Action]
Write-Output "$Dependency $Action command: $command"
if (-not $Execute) {
  Write-Output 'Dry run only. Add -Execute -ConfirmIsolatedTestEnvironment and provide -RemoteHost to run through SSH.'
  exit 0
}
if (-not $ConfirmIsolatedTestEnvironment) {
  throw 'Dependency fault injection is allowed only with -ConfirmIsolatedTestEnvironment.'
}
if ([string]::IsNullOrWhiteSpace($RemoteHost)) {
  throw '-RemoteHost is required when -Execute is used.'
}

& ssh.exe -t "$RemoteUser@$RemoteHost" $command
if ($LASTEXITCODE -ne 0) {
  throw "Remote dependency command failed with exit code $LASTEXITCODE"
}
