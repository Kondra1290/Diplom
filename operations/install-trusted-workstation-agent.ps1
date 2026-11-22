param(
  [Parameter(Mandatory=$true)][string]$DeviceMtlsUrl,
  [Parameter(Mandatory=$true)][string]$CertificateThumbprint,
  [string]$ServerCertificateThumbprint,
  [ValidateRange(1024, 65535)][int]$Port = 3546
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$sourceScript = Join-Path $PSScriptRoot 'trusted-workstation-agent.ps1'
$sourceTokenHelper = Join-Path $PSScriptRoot 'trusted-workstation-token-auth.ps1'
$sourceTokenSetupHelper = Join-Path $PSScriptRoot 'token-setup-helper.ps1'
if (-not (Test-Path -LiteralPath $sourceScript -PathType Leaf)) {
  throw "Trusted-workstation agent source was not found: $sourceScript"
}
if (-not (Test-Path -LiteralPath $sourceTokenHelper -PathType Leaf)) {
  throw "Trusted-workstation token helper was not found: $sourceTokenHelper"
}
if (-not (Test-Path -LiteralPath $sourceTokenSetupHelper -PathType Leaf)) {
  throw "Hardware-token setup helper was not found: $sourceTokenSetupHelper"
}

$targetDirectory = Join-Path $env:LOCALAPPDATA 'PasswordManager'
$targetScript = Join-Path $targetDirectory 'trusted-workstation-agent.ps1'
$targetTokenHelper = Join-Path $targetDirectory 'trusted-workstation-token-auth.ps1'
$targetTokenSetupHelper = Join-Path $targetDirectory 'token-setup-helper.ps1'
$configPath = Join-Path $targetDirectory 'trusted-workstation-agent.json'
$stdoutLogPath = Join-Path $targetDirectory 'trusted-workstation-agent.stdout.log'
$stderrLogPath = Join-Path $targetDirectory 'trusted-workstation-agent.stderr.log'
[void](New-Item -ItemType Directory -Path $targetDirectory -Force)

$normalizedThumbprint = ($CertificateThumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
$normalizedServerThumbprint = ($ServerCertificateThumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
$deviceCertificate = Get-Item "Cert:\CurrentUser\My\$normalizedThumbprint" -ErrorAction SilentlyContinue
if (-not $deviceCertificate) {
  throw "The trusted-workstation certificate is not installed for the current Windows user: $normalizedThumbprint"
}
if (-not $deviceCertificate.HasPrivateKey) {
  throw "The trusted-workstation certificate has no private key in the current Windows user profile: $normalizedThumbprint"
}
if ($deviceCertificate.NotAfter -le (Get-Date)) {
  throw "The trusted-workstation certificate has expired: $normalizedThumbprint"
}
function Test-PamDeviceSan($certificate) {
  $san = $certificate.Extensions |
    Where-Object { $_.Oid.Value -eq '2.5.29.17' } |
    Select-Object -First 1
  if (-not $san) { return $false }
  $matches = [regex]::Matches(
    $san.Format($false),
    'urn:pam:device:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}',
    [Text.RegularExpressions.RegexOptions]::IgnoreCase
  )
  return $matches.Count -eq 1
}
if (-not (Test-PamDeviceSan $deviceCertificate)) {
  throw "The selected certificate is not a trusted-workstation certificate: $($deviceCertificate.Subject)"
}
if ($normalizedServerThumbprint) {
  $serverCertificate = Get-Item "Cert:\CurrentUser\My\$normalizedServerThumbprint" -ErrorAction SilentlyContinue
  if (-not $serverCertificate -or -not $serverCertificate.HasPrivateKey -or $serverCertificate.NotAfter -le (Get-Date)) {
    throw "The local-agent HTTPS certificate is missing, expired, or has no private key: $normalizedServerThumbprint"
  }
  $serverAuth = @(
    $serverCertificate.Extensions |
      Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } |
      ForEach-Object { $_.EnhancedKeyUsages } |
      Where-Object { $_.Value -eq '1.3.6.1.5.5.7.3.1' }
  ).Count -gt 0
  if (-not $serverAuth) {
    throw "The local-agent HTTPS certificate does not contain the ServerAuth EKU: $normalizedServerThumbprint"
  }
}

$rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($deviceCertificate)
if (-not $rsa) {
  throw "The trusted-workstation RSA private key cannot be opened in the current Windows user profile: $normalizedThumbprint"
}
try {
  [void]$rsa.SignData(
    [Text.Encoding]::UTF8.GetBytes('pam-trusted-workstation-agent-install'),
    [Security.Cryptography.HashAlgorithmName]::SHA256,
    [Security.Cryptography.RSASignaturePadding]::Pkcs1
  )
} catch {
  throw "The trusted-workstation private key cannot be used by the current Windows user: $($_.Exception.Message)"
} finally {
  $rsa.Dispose()
}

Copy-Item -LiteralPath $sourceScript -Destination $targetScript -Force
Copy-Item -LiteralPath $sourceTokenHelper -Destination $targetTokenHelper -Force
Copy-Item -LiteralPath $sourceTokenSetupHelper -Destination $targetTokenSetupHelper -Force
[IO.File]::WriteAllText(
  $configPath,
  (@{
    deviceMtlsUrl = ([Uri]$DeviceMtlsUrl).AbsoluteUri
    certificateThumbprint = $normalizedThumbprint
    port = $Port
  } | ConvertTo-Json -Compress),
  [Text.UTF8Encoding]::new($false)
)
$configuration = [IO.File]::ReadAllText($configPath) | ConvertFrom-Json
if ($normalizedServerThumbprint) {
  $configuration | Add-Member -NotePropertyName serverCertificateThumbprint -NotePropertyValue $normalizedServerThumbprint
  [IO.File]::WriteAllText(
    $configPath,
    ($configuration | ConvertTo-Json -Compress),
    [Text.UTF8Encoding]::new($false)
  )
}

$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$command = "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$targetScript`" -ConfigPath `"$configPath`""
[void](New-Item -Path $runKey -Force)
New-ItemProperty -Path $runKey -Name 'PasswordManagerTrustedWorkstationAgent' -Value $command -PropertyType String -Force | Out-Null

$listeners = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
$listenerProcessIds = @(
  $listeners |
    ForEach-Object { $_.OwningProcess } |
    Sort-Object -Unique
)
foreach ($ownerPid in $listenerProcessIds) {
  $owner = Get-CimInstance Win32_Process -Filter "ProcessId=$ownerPid" -ErrorAction Stop
  if (
    -not $owner.CommandLine -or
    $owner.CommandLine.IndexOf($targetScript, [StringComparison]::OrdinalIgnoreCase) -lt 0
  ) {
    throw "Port $Port is already used by a process that is not this trusted-workstation agent (PID $ownerPid)."
  }
  Stop-Process -Id $ownerPid -Force -ErrorAction Stop
}

$arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$targetScript`" -ConfigPath `"$configPath`""
$agentProcess = Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList $arguments `
  -RedirectStandardOutput $stdoutLogPath -RedirectStandardError $stderrLogPath -PassThru

$healthUrl = "https://localhost:$Port/health"
$ready = $false
for ($attempt = 0; $attempt -lt 40; $attempt++) {
  Start-Sleep -Milliseconds 250
  if ($agentProcess.HasExited) { break }
  try {
    $health = Invoke-RestMethod -Uri $healthUrl -Method Get -TimeoutSec 2
    if ($health.status -eq 'ok') {
      $ready = $true
      break
    }
  } catch {}
}

if (-not $ready) {
  if (-not $agentProcess.HasExited) {
    Stop-Process -Id $agentProcess.Id -Force -ErrorAction SilentlyContinue
  }
  $diagnostic = @(
    if (Test-Path -LiteralPath $stderrLogPath) { [IO.File]::ReadAllText($stderrLogPath).Trim() }
    if (Test-Path -LiteralPath $stdoutLogPath) { [IO.File]::ReadAllText($stdoutLogPath).Trim() }
  ) | Where-Object { $_ }
  if ($diagnostic.Count -eq 0) { $diagnostic = @('The agent exited or did not answer its health endpoint.') }
  throw "Trusted-workstation agent failed to start on 127.0.0.1:${Port}: $($diagnostic -join ' | ')"
}

Write-Output "Trusted-workstation agent installed and healthy for the current Windows user on 127.0.0.1:$Port."
Write-Output "Agent diagnostics: $stderrLogPath"
