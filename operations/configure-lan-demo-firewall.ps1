[CmdletBinding()]
param(
  [ValidateNotNullOrEmpty()]
  [int[]]$Ports = @(3000, 3001, 3543, 3545, 5173)
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this script from an elevated PowerShell.'
}

foreach ($port in $Ports) {
  if ($port -lt 1 -or $port -gt 65535) { throw "Invalid TCP port: $port" }

  $displayName = "Password Manager LAN Demo TCP $port"
  $rule = Get-NetFirewallRule -DisplayName $displayName -ErrorAction SilentlyContinue
  if (-not $rule) {
    New-NetFirewallRule `
      -DisplayName $displayName `
      -Group 'Password Manager LAN Demo' `
      -Enabled True `
      -Direction Inbound `
      -Action Allow `
      -Protocol TCP `
      -LocalPort $port `
      -Profile Private `
      -RemoteAddress LocalSubnet | Out-Null
  } else {
    $rule | Set-NetFirewallRule `
      -Enabled True `
      -Direction Inbound `
      -Action Allow `
      -Profile Private `
      -RemoteAddress LocalSubnet | Out-Null
    $rule | Get-NetFirewallPortFilter | Set-NetFirewallPortFilter -Protocol TCP -LocalPort $port | Out-Null
  }

  Write-Output "Allowed TCP $port for Private/LocalSubnet."
}

Write-Output 'Password Manager LAN demonstration firewall rules are ready.'
