[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
  [string]$ApiUrl = 'https://diplom.demo.test:3000',
  [string]$UsernamePrefix = 'testuser',
  [ValidateRange(1, 50)][int]$Count = 10,
  [string]$PfxPassword = '12345678'
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'load-testing-users.common.ps1')

$certificateDirectory = Join-Path $projectRoot 'backend\certs\testing'
$archiveDirectory = Join-Path $certificateDirectory 'archive'
$adminPfxPath = Join-Path $certificateDirectory 'admin1-testing.pfx'
$caPath = Join-Path $projectRoot 'backend\certs\ca-cert.pem'
$usernames = @(Get-LoadTestingUsernames -Prefix $UsernamePrefix -Count $Count)

if (-not $PSCmdlet.ShouldProcess(
  ($usernames -join ', '),
  'Delete load-testing users and their hidden testing certificates'
)) {
  return
}

$users = @(Invoke-PamApiViaNode -ApiUrl $ApiUrl -PfxPath $adminPfxPath `
  -PfxPassword $PfxPassword -CaPath $caPath -Method GET -Path '/admin/users')
  $knownUsers = @{}
  foreach ($user in $users) { $knownUsers[[string]$user.username] = $true }

  foreach ($username in $usernames) {
    if ($knownUsers.ContainsKey($username)) {
      $null = Invoke-PamApiViaNode `
        -ApiUrl $ApiUrl -PfxPath $adminPfxPath -PfxPassword $PfxPassword -CaPath $caPath `
        -Method DELETE `
        -Path "/admin/users/$([Uri]::EscapeDataString($username))"
      Write-Output "Deleted load-testing user: $username"
    } else {
      Write-Output "User is already absent: $username"
    }

    foreach ($suffix in @(
      '-testing.pfx',
      '-testing-cert.pem',
      '-testing-key.pem',
      '-testing.csr',
      '-testing.ext'
    )) {
      $path = Join-Path $certificateDirectory "$username$suffix"
      if (Test-Path -LiteralPath $path -PathType Leaf) {
        Remove-Item -LiteralPath $path -Force
        Write-Output "Deleted testing certificate artifact: $path"
      }
    }

    if (Test-Path -LiteralPath $archiveDirectory -PathType Container) {
      Get-ChildItem -LiteralPath $archiveDirectory -Directory -Filter "$username-*" |
        Remove-Item -Recurse -Force
    }
  }

Write-Output 'Load-testing users and their testing certificates were removed.'
