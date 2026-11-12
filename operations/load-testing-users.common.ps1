$ErrorActionPreference = 'Stop'

function Invoke-PamApiViaNode {
  param(
    [Parameter(Mandatory)][string]$ApiUrl,
    [Parameter(Mandatory)][string]$PfxPath,
    [Parameter(Mandatory)][string]$PfxPassword,
    [Parameter(Mandatory)][string]$CaPath,
    [Parameter(Mandatory)][ValidateSet('GET', 'POST', 'DELETE')][string]$Method,
    [Parameter(Mandatory)][string]$Path,
    [AllowNull()][object]$Body
  )

  $helperPath = Join-Path $PSScriptRoot 'load-testing-users-api.mjs'
  $bodyBase64 = ''
  if ($null -ne $Body) {
    $json = ConvertTo-Json -InputObject $Body -Depth 20 -Compress
    $bodyBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
  }

  $output = & node $helperPath $Method $ApiUrl $PfxPath $PfxPassword $CaPath $Path $bodyBase64
  if ($LASTEXITCODE -ne 0) {
    throw "PAM API helper failed with exit code $LASTEXITCODE."
  }
  $text = ($output -join [Environment]::NewLine)
  if ([string]::IsNullOrWhiteSpace($text)) { return $null }
  $parsed = $text | ConvertFrom-Json
  if ($parsed -is [array]) {
    foreach ($item in $parsed) { Write-Output $item }
    return
  }
  return $parsed
}

function Get-LoadTestingUsernames {
  param(
    [ValidateNotNullOrEmpty()][string]$Prefix = 'testuser',
    [ValidateRange(1, 50)][int]$Count = 10
  )

  if ($Prefix -notmatch '^[a-z0-9][a-z0-9._-]{0,55}$') {
    throw "Invalid load-testing username prefix: $Prefix"
  }

  return @(1..$Count | ForEach-Object { "$Prefix$_" })
}
