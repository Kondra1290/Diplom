$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot 'remove-legacy-ldap-root-secret.mjs'

Push-Location (Split-Path -Parent $PSScriptRoot)

try {
  & (Get-Command node.exe).Source $scriptPath
  if ($LASTEXITCODE -ne 0) {
    throw "Legacy LDAP RootDN secret removal failed with exit code $LASTEXITCODE."
  }
} finally {
  Pop-Location
}
