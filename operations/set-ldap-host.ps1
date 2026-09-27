[CmdletBinding()]
param(
  [string]$Address = '192.168.56.11',
  [string]$HostName = 'ldap.corp.test'
)

$ErrorActionPreference = 'Stop'

$currentIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($currentIdentity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this script from an elevated PowerShell window (Run as administrator).'
}

$diagnosticPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'backend\.temp\set-ldap-host.log'
Start-Transcript -LiteralPath $diagnosticPath -Force | Out-Null

if ($Address -notmatch '^192\.168\.56\.[0-9]{1,3}$') {
  throw "Unexpected LDAP address: $Address"
}
if ($HostName -ne 'ldap.corp.test') {
  throw "Unexpected LDAP host name: $HostName"
}

$hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
$backupRoot = Join-Path (Split-Path -Parent $PSScriptRoot) '.backups\windows-hosts'
New-Item -ItemType Directory -Force -Path $backupRoot | Out-Null
$backupPath = Join-Path $backupRoot ("hosts-before-ldap-switch-{0}.bak" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
$knownGoodBackup = Get-ChildItem -LiteralPath $backupRoot -Filter 'hosts-before-ldap-switch-*.bak' -File |
  Where-Object Length -gt 0 |
  Sort-Object LastWriteTime -Descending |
  Select-Object -First 1
if ((Get-Item -LiteralPath $hostsPath).Length -gt 0) {
  Copy-Item -LiteralPath $hostsPath -Destination $backupPath
  $sourcePath = $hostsPath
} elseif ($knownGoodBackup) {
  $sourcePath = $knownGoodBackup.FullName
  $backupPath = $knownGoodBackup.FullName
} else {
  throw 'The Windows hosts file is empty and no non-empty backup is available.'
}

$lines = @(Get-Content -LiteralPath $sourcePath | Where-Object {
  $_ -notmatch '(^|\s)ldap\.corp\.test(\s|$)'
})
$lines += "$Address $HostName"
$temporaryPath = Join-Path $backupRoot 'hosts.pending'
$serialized = ($lines -join [Environment]::NewLine) + [Environment]::NewLine
if ($serialized -notmatch "(?m)^$([regex]::Escape($Address))\s+$([regex]::Escape($HostName))\r?$") {
  throw 'Refusing to write an invalid hosts file.'
}
[IO.File]::WriteAllText($temporaryPath, $serialized, [Text.Encoding]::ASCII)

try {
  Copy-Item -LiteralPath $temporaryPath -Destination $hostsPath -Force
  $written = Get-Content -LiteralPath $hostsPath -Raw
  if ($written -notmatch "(?m)^$([regex]::Escape($Address))\s+$([regex]::Escape($HostName))\r?$") {
    throw 'The LDAP hosts entry was not persisted.'
  }
  Clear-DnsClientCache
} catch {
  Copy-Item -LiteralPath $backupPath -Destination $hostsPath -Force
  throw
} finally {
  Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
}

$resolved = [Net.Dns]::GetHostAddresses($HostName) |
  Where-Object AddressFamily -eq InterNetwork |
  Select-Object -ExpandProperty IPAddressToString
if ($Address -notin $resolved) {
  throw "$HostName does not resolve to $Address after updating hosts."
}

Write-Host "${HostName} now resolves to ${Address}. Backup: ${backupPath}"
Stop-Transcript | Out-Null
