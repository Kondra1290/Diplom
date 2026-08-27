param(
  [string]$VaultAddress = 'https://192.168.56.13:8300',
  [string]$AuditFilePath = '/var/log/vault/vault-audit.log',
  [string]$VaultClientCidrs = '192.168.56.1/32'
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$environmentPath = Join-Path $projectRoot 'backend\.env'

if (-not (Test-Path -LiteralPath $environmentPath -PathType Leaf)) {
  throw "Backend environment file was not found: $environmentPath"
}

$uri = [Uri]$VaultAddress
if ($uri.Scheme -ne 'https' -or [string]::IsNullOrWhiteSpace($uri.Host)) {
  throw 'VaultAddress must be an absolute HTTPS URI.'
}

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupPath = "$environmentPath.backup-$timestamp"
Copy-Item -LiteralPath $environmentPath -Destination $backupPath

$updates = [ordered]@{
  VAULT_ADDR = $uri.AbsoluteUri.TrimEnd('/')
  VAULT_AUDIT_FILE_PATH = $AuditFilePath
  VAULT_CLIENT_CIDRS = $VaultClientCidrs
}
$seen = @{}
$lines = [System.Collections.Generic.List[string]]::new()

foreach ($line in [IO.File]::ReadAllLines($environmentPath)) {
  if ($line -match '^\s*([^#=\s]+)\s*=') {
    $name = $matches[1]
    if ($updates.Contains($name)) {
      if (-not $seen.ContainsKey($name)) {
        $lines.Add("$name=$($updates[$name])")
        $seen[$name] = $true
      }
      continue
    }
  }
  $lines.Add($line)
}

foreach ($entry in $updates.GetEnumerator()) {
  if (-not $seen.ContainsKey($entry.Key)) {
    $lines.Add("$($entry.Key)=$($entry.Value)")
  }
}

[IO.File]::WriteAllLines($environmentPath, $lines, [Text.UTF8Encoding]::new($false))
Write-Output "Environment backup created: $backupPath"
Write-Output "Vault endpoint updated: $($uri.AbsoluteUri.TrimEnd('/'))"
Write-Output "Vault primary audit path updated: $AuditFilePath"
Write-Output "Vault AppRole client CIDRs updated: $VaultClientCidrs"
