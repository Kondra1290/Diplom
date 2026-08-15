param(
  [switch]$Apply,
  [string]$ServiceAccount,
  [string]$OwnerAccount
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

. (Join-Path $PSScriptRoot 'common.ps1')

$environmentPath = Join-Path $script:ProjectRoot 'backend\.env'
$environmentAcl = Get-Acl -LiteralPath $environmentPath
$owner = if ($OwnerAccount) { $OwnerAccount } else { $environmentAcl.Owner }
$ownerIdentity = [System.Security.Principal.NTAccount]::new($owner).Translate(
  [System.Security.Principal.SecurityIdentifier]
)
$systemIdentity = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$administratorsIdentity = [System.Security.Principal.SecurityIdentifier]::new(
  'S-1-5-32-544'
)
$settings = Import-EnvironmentSettings -Path $environmentPath
$paths = [System.Collections.Generic.HashSet[string]]::new(
  [System.StringComparer]::OrdinalIgnoreCase
)

function Add-SensitivePath {
  param([string]$Path)

  if ($Path -and (Test-Path -LiteralPath $Path -PathType Leaf)) {
    [void]$script:paths.Add((Resolve-Path -LiteralPath $Path).Path)
  }
}

Add-SensitivePath -Path $environmentPath
Add-SensitivePath -Path (Join-Path $script:ProjectRoot 'vault\runtime\bootstrap.encrypted.json')

Get-ChildItem -LiteralPath (Join-Path $script:ProjectRoot 'backend') -Filter '.env.backup-*' -File |
  ForEach-Object { Add-SensitivePath -Path $_.FullName }

foreach ($directory in @(
  (Join-Path $script:ProjectRoot 'backend\certs'),
  (Join-Path $script:ProjectRoot 'opa\certs'),
  (Join-Path $script:ProjectRoot 'vault\certs')
)) {
  if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
    continue
  }

  Get-ChildItem -LiteralPath $directory -File | Where-Object {
    $_.Name -like '*-key.pem' -or $_.Extension -ieq '.pfx'
  } | ForEach-Object { Add-SensitivePath -Path $_.FullName }
}

Write-Output "Sensitive files discovered: $($paths.Count)"
Write-Output "Owner account retained with FullControl: $owner"

if ($ServiceAccount) {
  $serviceIdentity = [System.Security.Principal.NTAccount]::new(
    $ServiceAccount
  ).Translate([System.Security.Principal.SecurityIdentifier])
  Write-Output "Service account granted ReadAndExecute: $ServiceAccount"
}

if (-not $Apply) {
  $paths | Sort-Object | ForEach-Object { Write-Output "WOULD_HARDEN $_" }
  Write-Output 'Preview only. Run again with -Apply after stopping the local stack.'
  exit 0
}

$fullControl = [System.Security.AccessControl.FileSystemRights]::FullControl
$readOnly = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
$inheritance = [System.Security.AccessControl.InheritanceFlags]::None
$propagation = [System.Security.AccessControl.PropagationFlags]::None
$allow = [System.Security.AccessControl.AccessControlType]::Allow

foreach ($path in $paths) {
  $acl = [System.Security.AccessControl.FileSecurity]::new()
  $acl.SetAccessRuleProtection($true, $false)
  $acl.SetOwner($ownerIdentity)

  foreach ($identity in @(
    $ownerIdentity,
    $systemIdentity,
    $administratorsIdentity
  )) {
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
      $identity,
      $fullControl,
      $inheritance,
      $propagation,
      $allow
    )
    $acl.AddAccessRule($rule)
  }

  if ($ServiceAccount -and $ServiceAccount -ne $owner) {
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
      $serviceIdentity,
      $readOnly,
      $inheritance,
      $propagation,
      $allow
    )
    $acl.AddAccessRule($rule)
  }

  Set-Acl -LiteralPath $path -AclObject $acl
  Write-Output "HARDENED $path"
}

Write-Output 'Sensitive-file ACL hardening completed.'
