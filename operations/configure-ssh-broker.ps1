param(
  [string]$TargetUrl = 'ssh://192.168.56.11:22',
  [Parameter(Mandatory)]
  [string]$HostKeyFingerprint
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$projectRoot = Split-Path -Parent $PSScriptRoot
$environmentPath = Join-Path $projectRoot 'backend\.env'

if (-not (Test-Path -LiteralPath $environmentPath -PathType Leaf)) {
  throw "Backend environment file was not found: $environmentPath"
}

$target = [Uri]$TargetUrl
if (
  $target.Scheme -ne 'ssh' -or
  [string]::IsNullOrWhiteSpace($target.Host) -or
  -not [string]::IsNullOrEmpty($target.UserInfo) -or
  $target.AbsolutePath -ne '/' -or
  -not [string]::IsNullOrEmpty($target.Query) -or
  -not [string]::IsNullOrEmpty($target.Fragment)
) {
  throw 'TargetUrl must be a credential-free ssh://host:port endpoint.'
}

$port = if ($target.IsDefaultPort) { 22 } else { $target.Port }
if ($port -lt 1 -or $port -gt 65535) {
  throw 'TargetUrl contains an invalid TCP port.'
}
if ($HostKeyFingerprint -notmatch '^SHA256:[A-Za-z0-9+/]+={0,2}$') {
  throw 'HostKeyFingerprint must use the SHA256:BASE64 OpenSSH format.'
}

$authority = "$($target.Host.ToLowerInvariant()):$port"
$updates = [ordered]@{}
$lines = [System.Collections.Generic.List[string]]::new()

foreach ($line in [IO.File]::ReadAllLines($environmentPath)) {
  $lines.Add($line)
}

$allowlistLine = $lines | Where-Object { $_ -match '^ACCESS_TARGET_ALLOWLIST=' } | Select-Object -First 1
$allowlist = [System.Collections.Generic.List[string]]::new()
if ($allowlistLine) {
  ($allowlistLine.Substring('ACCESS_TARGET_ALLOWLIST='.Length) -split ',') |
    ForEach-Object {
      $value = $_.Trim()
      if ($value -and -not $allowlist.Contains($value)) {
        $allowlist.Add($value)
      }
    }
}
if (-not $allowlist.Contains($authority)) {
  $allowlist.Add($authority)
}
$updates.ACCESS_TARGET_ALLOWLIST = $allowlist -join ','
$updates.SSH_HOST_KEY_ALLOWLIST = "$authority=$HostKeyFingerprint"

foreach ($entry in $updates.GetEnumerator()) {
  $replacement = "$($entry.Key)=$($entry.Value)"
  $replaced = $false
  for ($index = 0; $index -lt $lines.Count; $index += 1) {
    if ($lines[$index] -match "^$([regex]::Escape($entry.Key))=") {
      if (-not $replaced) {
        $lines[$index] = $replacement
        $replaced = $true
      } else {
        $lines.RemoveAt($index)
        $index -= 1
      }
    }
  }
  if (-not $replaced) {
    $lines.Add($replacement)
  }
}

[IO.File]::WriteAllLines(
  $environmentPath,
  $lines,
  [Text.UTF8Encoding]::new($false)
)

Write-Output "SSH broker target configured: $authority"
Write-Output "SSH host key pinned: $HostKeyFingerprint"
