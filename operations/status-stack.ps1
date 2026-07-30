$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'common.ps1')

$status = Get-StackServiceStatus
$status | Format-Table -AutoSize

$unavailable = @($status | Where-Object { -not $_.Available })

if ($unavailable.Count -gt 0) {
  Write-Warning "Unavailable services: $($unavailable.Service -join ', ')"
  exit 1
}

Write-Output 'All service ports are available.'
