param(
  [ValidatePattern('^[a-zA-Z0-9._-]+$')]
  [string]$Username = 'petrov',

  [ValidateSet('Open', 'Reset', 'Remove')]
  [string]$Action = 'Open'
)

$ErrorActionPreference = 'Stop'

$edgeCandidates = @(
  'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
  'C:\Program Files\Microsoft\Edge\Application\msedge.exe'
)
$edgePath = $edgeCandidates | Where-Object {
  Test-Path -LiteralPath $_
} | Select-Object -First 1

if (-not $edgePath) {
  throw 'Microsoft Edge was not found.'
}

$profileBase = Join-Path $env:LOCALAPPDATA 'PasswordManagerDemo\BrowserProfiles'
$profileDirectory = Join-Path $profileBase $Username
$expectedPrefix = [IO.Path]::GetFullPath($profileBase).TrimEnd('\') + '\'
$resolvedTarget = [IO.Path]::GetFullPath($profileDirectory)

if (
  -not $resolvedTarget.StartsWith(
    $expectedPrefix,
    [StringComparison]::OrdinalIgnoreCase
  )
) {
  throw "Unsafe browser profile path: $resolvedTarget"
}

if ($Action -in @('Reset', 'Remove') -and (Test-Path -LiteralPath $profileDirectory)) {
  $existingTarget = (Resolve-Path -LiteralPath $profileDirectory).Path

  if (
    -not $existingTarget.StartsWith(
      $expectedPrefix,
      [StringComparison]::OrdinalIgnoreCase
    )
  ) {
    throw "Refusing to remove an unexpected path: $existingTarget"
  }

  Remove-Item -LiteralPath $existingTarget -Recurse -Force
  Write-Output "Removed isolated Edge profile: $existingTarget"
}

if ($Action -eq 'Remove') {
  exit 0
}

$certificate = Get-ChildItem Cert:\CurrentUser\My | Where-Object {
  $_.Subject -eq "CN=$Username" -and $_.HasPrivateKey
} | Select-Object -First 1

if (-not $certificate) {
  throw "Certificate CN=$Username with a private key was not found in Cert:\CurrentUser\My."
}

New-Item -ItemType Directory -Path $profileDirectory -Force | Out-Null

$arguments = @(
  "--user-data-dir=$profileDirectory",
  '--profile-directory=Default',
  '--no-first-run',
  '--new-window',
  'https://localhost:3000/ldap/me'
)

Start-Process -FilePath $edgePath -ArgumentList $arguments -WindowStyle Normal

Write-Output "Opened isolated Edge profile for CN=$Username."
Write-Output "Profile directory: $profileDirectory"
Write-Output 'Select the requested client certificate, verify /ldap/me, then open https://localhost:5173 in the same window.'
