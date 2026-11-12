param(
  [ValidateRange(1024, 65535)]
  [int]$Port = 3543,
  [string]$PublicUrl = 'https://localhost:3543'
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$environmentPath = Join-Path $projectRoot 'backend\.env'
if (-not (Test-Path -LiteralPath $environmentPath -PathType Leaf)) {
  throw "Backend environment file was not found: $environmentPath"
}
$uri = [Uri]$PublicUrl
if ($uri.Scheme -ne 'https' -or [string]::IsNullOrWhiteSpace($uri.Host) -or $uri.Port -ne $Port) {
  throw 'PublicUrl должен быть абсолютным HTTPS-адресом с настроенным портом службы регистрации аппаратных токенов.'
}

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupPath = "$environmentPath.backup-$timestamp"
Copy-Item -LiteralPath $environmentPath -Destination $backupPath
$updates = [ordered]@{
  ENROLLMENT_AGENT_PORT = [string]$Port
  ENROLLMENT_AGENT_PUBLIC_URL = $uri.AbsoluteUri.TrimEnd('/')
}
$obsolete = @('STATION_BOOTSTRAP_PORT', 'STATION_BOOTSTRAP_PUBLIC_URL', 'STATION_BOOTSTRAP_HOST', 'VAULT_PKI_STATION_ROLE')
$seen = @{}
$lines = [System.Collections.Generic.List[string]]::new()
foreach ($line in [IO.File]::ReadAllLines($environmentPath)) {
  if ($line -match '^\s*([^#=\s]+)\s*=') {
    $name = $matches[1]
    if ($name -in $obsolete) { continue }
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
  if (-not $seen.ContainsKey($entry.Key)) { $lines.Add("$($entry.Key)=$($entry.Value)") }
}
[IO.File]::WriteAllLines($environmentPath, $lines, [Text.UTF8Encoding]::new($false))
Write-Output "Environment backup created: $backupPath"
Write-Output "Интерфейс службы регистрации аппаратных токенов настроен: $($uri.AbsoluteUri.TrimEnd('/'))"
