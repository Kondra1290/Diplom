param(
  [string]$OutputPath = (Join-Path $PSScriptRoot '..\runtime\pam-audit-receiver-deploy.tar.gz')
)

$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$outputCandidate = if ([System.IO.Path]::IsPathRooted($OutputPath)) {
  $OutputPath
} else {
  Join-Path $projectRoot $OutputPath
}
$outputFullPath = [System.IO.Path]::GetFullPath($outputCandidate)
$outputDirectory = Split-Path -Parent $outputFullPath
$temporaryRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
$staging = Join-Path $temporaryRoot ("pam-audit-receiver-{0}" -f [guid]::NewGuid())

function Read-EnvironmentValue {
  param([string]$Path, [string]$Name)

  $line = Get-Content -LiteralPath $Path | Where-Object {
    $_ -match ('^{0}=' -f [regex]::Escape($Name))
  } | Select-Object -Last 1
  if (-not $line) {
    throw "Missing $Name in $Path"
  }
  return ($line -split '=', 2)[1].Trim()
}

try {
  $appDirectory = Join-Path $staging 'app'
  $receiverDirectory = Join-Path $appDirectory 'audit-receiver'
  $configDirectory = Join-Path $staging 'config'
  New-Item -ItemType Directory -Path $receiverDirectory -Force | Out-Null
  New-Item -ItemType Directory -Path $configDirectory -Force | Out-Null
  New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null

  $backendEnv = Join-Path $projectRoot 'backend\.env'
  $chainId = Read-EnvironmentValue -Path $backendEnv -Name 'AUDIT_CHECKPOINT_CHAIN_ID'
  $systemId = Read-EnvironmentValue -Path $backendEnv -Name 'AUDIT_CHECKPOINT_SYSTEM_ID'
  $environmentId = Read-EnvironmentValue -Path $backendEnv -Name 'AUDIT_CHECKPOINT_ENVIRONMENT_ID'

  $certificateDirectory = Join-Path $projectRoot 'backend\certs'
  $clientCertificate = Join-Path $certificateDirectory 'audit-receiver-client-cert.pem'
  $openssl = 'C:\Program Files\Git\usr\bin\openssl.exe'
  if (-not (Test-Path -LiteralPath $openssl)) {
    throw "OpenSSL was not found at $openssl"
  }
  $fingerprintOutput = & $openssl x509 -in $clientCertificate -noout -fingerprint -sha256
  if ($LASTEXITCODE -ne 0 -or $fingerprintOutput -notmatch '=([0-9A-F:]{95})$') {
    throw 'Could not determine the backend client-certificate fingerprint'
  }
  $fingerprint = $Matches[1]

  Copy-Item -LiteralPath (Join-Path $projectRoot 'operations\remote-audit-checkpoint-receiver.mjs') -Destination $appDirectory
  Copy-Item -LiteralPath (Join-Path $projectRoot 'operations\verify-audit-checkpoint-archive.mjs') -Destination $appDirectory
  foreach ($module in @('checkpoint-protocol.mjs', 'file-checkpoint-store.mjs', 'server.mjs')) {
    Copy-Item -LiteralPath (Join-Path $projectRoot "operations\audit-receiver\$module") -Destination $receiverDirectory
  }
  Copy-Item -LiteralPath (Join-Path $projectRoot 'operations\audit-receiver\install.sh') -Destination $staging
  Copy-Item -LiteralPath (Join-Path $projectRoot 'operations\audit-receiver\pam-audit-receiver.service') -Destination $staging
  Copy-Item -LiteralPath (Join-Path $projectRoot 'operations\audit-receiver\pam-audit-receiver-verify.service') -Destination $staging
  Copy-Item -LiteralPath (Join-Path $projectRoot 'operations\audit-receiver\pam-audit-receiver-verify.timer') -Destination $staging
  Copy-Item -LiteralPath (Join-Path $certificateDirectory 'audit-receiver-server-cert.pem') -Destination (Join-Path $configDirectory 'server-cert.pem')
  Copy-Item -LiteralPath (Join-Path $certificateDirectory 'audit-receiver-server-key.pem') -Destination (Join-Path $configDirectory 'server-key.pem')
  Copy-Item -LiteralPath (Join-Path $certificateDirectory 'audit-receiver-ca-cert.pem') -Destination (Join-Path $configDirectory 'client-ca-cert.pem')
  Copy-Item -LiteralPath (Join-Path $projectRoot 'vault\runtime\audit-checkpoint-public-keyring.json') -Destination $configDirectory

  $receiverEnvironment = @(
    'AUDIT_RECEIVER_HOST=0.0.0.0'
    'AUDIT_RECEIVER_PORT=9443'
    'AUDIT_RECEIVER_TLS_KEY_PATH=/etc/pam-audit-receiver/server-key.pem'
    'AUDIT_RECEIVER_TLS_CERT_PATH=/etc/pam-audit-receiver/server-cert.pem'
    'AUDIT_RECEIVER_CLIENT_CA_PATH=/etc/pam-audit-receiver/client-ca-cert.pem'
    'AUDIT_CHECKPOINT_KEYRING_PATH=/etc/pam-audit-receiver/audit-checkpoint-public-keyring.json'
    'AUDIT_RECEIVER_STORAGE_PATH=/var/lib/pam-audit-receiver/checkpoints.ndjson'
    "AUDIT_RECEIVER_SYSTEM_ID=$systemId"
    "AUDIT_RECEIVER_ENVIRONMENT_ID=$environmentId"
    "AUDIT_RECEIVER_CHAIN_ID=$chainId"
    'AUDIT_RECEIVER_EXPECTED_CLIENT_URI_SAN=urn:pam:backend:audit-checkpoint'
    "AUDIT_RECEIVER_EXPECTED_CLIENT_FINGERPRINT256=$fingerprint"
    'AUDIT_RECEIVER_MAX_FUTURE_SKEW_SECONDS=300'
    'AUDIT_RECEIVER_MAX_CONNECTIONS=32'
    'AUDIT_RECEIVER_ALLOW_LEGACY_V1=false'
  )
  [System.IO.File]::WriteAllLines(
    (Join-Path $configDirectory 'receiver.env'),
    $receiverEnvironment,
    [System.Text.UTF8Encoding]::new($false)
  )

  if (Test-Path -LiteralPath $outputFullPath) {
    Remove-Item -LiteralPath $outputFullPath -Force
  }
  tar.exe -czf $outputFullPath -C $staging .
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not create the receiver deployment archive'
  }
  Write-Output $outputFullPath
}
finally {
  $resolvedStaging = [System.IO.Path]::GetFullPath($staging)
  if ($resolvedStaging.StartsWith($temporaryRoot, [System.StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $resolvedStaging)) {
    Remove-Item -LiteralPath $resolvedStaging -Recurse -Force
  }
}
