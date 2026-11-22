param([switch]$VerifyOnly)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not (Get-PSDrive -Name Cert -ErrorAction SilentlyContinue)) {
  [void](New-PSDrive -Name Cert -PSProvider Certificate -Root '\')
}

$packageRoot = $PSScriptRoot
$manifestPath = Join-Path $packageRoot 'manifest.json'
$signaturePath = Join-Path $packageRoot 'manifest.sig'
$ticketPath = Join-Path $packageRoot 'enrollment-ticket.json'
$consumedMarkerPath = Join-Path $packageRoot '.enrollment-package-consumed.json'
$caPath = Join-Path $packageRoot 'server-ca.cer'
$temporaryDirectory = Join-Path $env:TEMP "pam-device-package-$([Guid]::NewGuid().ToString('N'))"
$enrollmentLogDirectory = Join-Path $env:LOCALAPPDATA 'PasswordManager'
$enrollmentLogPath = Join-Path $enrollmentLogDirectory 'trusted-workstation-enrollment-last.log'
$reportSecret = $null
$ticket = $null
$transcriptStarted = $false

[void](New-Item -ItemType Directory -Path $enrollmentLogDirectory -Force)
try {
  Start-Transcript -LiteralPath $enrollmentLogPath -Force | Out-Null
  $transcriptStarted = $true
} catch {
  Write-Warning "The enrollment transcript could not be started: $($_.Exception.Message)"
}

function Get-NormalizedThumbprint([string]$Value) {
  return ($Value -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
}

function Invoke-CertreqNew(
  [Parameter(Mandatory)][string]$InfPath,
  [Parameter(Mandatory)][string]$CsrPath,
  [Parameter(Mandatory)][string]$Description
) {
  $previousPreference = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $certreqOutput = & certreq.exe -user -new $InfPath $CsrPath 2>&1
    $certreqExitCode = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previousPreference
  }
  if ($certreqExitCode -ne 0 -or -not (Test-Path -LiteralPath $CsrPath -PathType Leaf)) {
    $details = ($certreqOutput | Out-String).Trim()
    if ([string]::IsNullOrWhiteSpace($details)) { $details = 'certreq.exe returned no diagnostic output.' }
    throw "$Description failed (certreq exit $certreqExitCode): $details"
  }
}

function Assert-ReadyTpm {
  $tpm = $null
  $getTpmDiagnostic = ''
  $getTpmCommand = Get-Command -Name 'Get-Tpm' -CommandType Cmdlet -ErrorAction SilentlyContinue |
    Where-Object { $_.ModuleName -eq 'TrustedPlatformModule' } |
    Select-Object -First 1

  if ($getTpmCommand) {
    try {
      $tpm = & $getTpmCommand | Select-Object -First 1
    } catch {
      $getTpmDiagnostic = "Get-Tpm failed: $($_.Exception.Message)"
    }
  } else {
    $getTpmDiagnostic = 'The TrustedPlatformModule Get-Tpm cmdlet is unavailable.'
  }

  if ($null -ne $tpm) {
    $presentProperty = $tpm.PSObject.Properties['TpmPresent']
    $readyProperty = $tpm.PSObject.Properties['TpmReady']
    if ($null -ne $presentProperty -and $null -ne $readyProperty) {
      if (-not [bool]$presentProperty.Value -or -not [bool]$readyProperty.Value) {
        throw 'A ready TPM 2.0 is required for trusted-workstation enrollment.'
      }
      return
    }
    $getTpmDiagnostic = "Get-Tpm returned $($tpm.GetType().FullName) without TpmPresent/TpmReady."
  }

  # Some Windows/PowerShell builds expose an incompatible Get-Tpm result even
  # though the TPM-backed CNG provider is usable. Probe that provider directly;
  # the temporary non-exportable key is deleted before enrollment continues.
  $probeName = "pam-tpm-probe-$([Guid]::NewGuid().ToString('N'))"
  $probeKey = $null
  try {
    $creationParameters = [Security.Cryptography.CngKeyCreationParameters]::new()
    $creationParameters.Provider = [Security.Cryptography.CngProvider]::new(
      'Microsoft Platform Crypto Provider'
    )
    $creationParameters.KeyUsage = [Security.Cryptography.CngKeyUsages]::Signing
    $creationParameters.ExportPolicy = [Security.Cryptography.CngExportPolicies]::None
    $probeKey = [Security.Cryptography.CngKey]::Create(
      [Security.Cryptography.CngAlgorithm]::Rsa,
      $probeName,
      $creationParameters
    )
  } catch {
    throw "A ready TPM 2.0 could not be confirmed. $getTpmDiagnostic Microsoft Platform Crypto Provider failed: $($_.Exception.Message)"
  } finally {
    if ($probeKey) {
      try { $probeKey.Delete() } finally { $probeKey.Dispose() }
    }
  }
  Write-Warning "$getTpmDiagnostic TPM readiness was confirmed through Microsoft Platform Crypto Provider."
}

function Assert-PackageIntegrity {
  foreach ($required in @(
    'manifest.json',
    'manifest.sig',
    'enrollment-ticket.json',
    'server-ca.cer',
    'trusted-workstation-agent.ps1',
    'trusted-workstation-token-auth.ps1',
    'token-setup-helper.ps1'
  )) {
    if (-not (Test-Path -LiteralPath (Join-Path $packageRoot $required) -PathType Leaf)) {
      throw "Required enrollment package file is missing: $required"
    }
  }

  $manifestBytes = [IO.File]::ReadAllBytes($manifestPath)
  $manifest = [Text.Encoding]::UTF8.GetString($manifestBytes) | ConvertFrom-Json
  if ($manifest.version -ne 1 -or $manifest.signatureAlgorithm -ne 'RSA-SHA256') {
    throw 'Unsupported enrollment package manifest.'
  }
  $signature = [Convert]::FromBase64String([IO.File]::ReadAllText($signaturePath).Trim())
  $signer = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
    [Convert]::FromBase64String([string]$manifest.signingCertificateBase64)
  )
  if ($signer.NotBefore -gt (Get-Date) -or $signer.NotAfter -le (Get-Date)) {
    throw 'The enrollment package signing certificate is not currently valid.'
  }
  $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($signer)
  try {
    $signatureValid = $rsa.VerifyData(
      $manifestBytes,
      $signature,
      [Security.Cryptography.HashAlgorithmName]::SHA256,
      [Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
  } finally {
    if ($rsa) { $rsa.Dispose() }
  }
  if (-not $signatureValid) { throw 'The enrollment package manifest signature is invalid.' }

  $ca = [Security.Cryptography.X509Certificates.X509Certificate2]::new($caPath)
  if ($ca.Subject -ne $ca.Issuer) { throw 'The package CA certificate is not a root certificate.' }
  Import-Certificate -FilePath $caPath -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
  $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
  try {
    $chain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    $chain.ChainPolicy.VerificationFlags = [Security.Cryptography.X509Certificates.X509VerificationFlags]::NoFlag
    if (-not $chain.Build($signer)) {
      $errors = @($chain.ChainStatus | ForEach-Object { $_.StatusInformation.Trim() }) -join '; '
      throw "The package signing certificate chain is invalid: $errors"
    }
    $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
    if ((Get-NormalizedThumbprint $root.Thumbprint) -ne (Get-NormalizedThumbprint $ca.Thumbprint)) {
      throw 'The package was not signed by a certificate issued by the included project CA.'
    }
  } finally {
    $chain.Dispose()
    $signer.Dispose()
    $ca.Dispose()
  }

  $allowedFiles = @(
    'Enroll-TrustedWorkstation.ps1',
    'trusted-workstation-agent.ps1',
    'trusted-workstation-token-auth.ps1',
    'token-setup-helper.ps1',
    'enrollment-ticket.json',
    'server-ca.cer'
  )
  $manifestFiles = @($manifest.files)
  if ($manifestFiles.Count -ne $allowedFiles.Count) {
    throw 'The enrollment package contains an unexpected manifest file list.'
  }
  foreach ($item in $manifestFiles) {
    $name = [string]$item.path
    if ($name -notin $allowedFiles) { throw "Unexpected file in enrollment manifest: $name" }
    $path = Join-Path $packageRoot $name
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($actual -ne ([string]$item.sha256).ToUpperInvariant()) {
      throw "Enrollment package file checksum mismatch: $name"
    }
    if ((Get-Item -LiteralPath $path).Length -ne [long]$item.size) {
      throw "Enrollment package file size mismatch: $name"
    }
  }
  return $manifest
}

function Invoke-AgentApi([string]$Operation, [string]$Secret, [hashtable]$Body) {
  $requestPath = Join-Path $temporaryDirectory "api-$Operation-request.json"
  $responsePath = Join-Path $temporaryDirectory "api-$Operation-response.json"
  [IO.File]::WriteAllText(
    $requestPath,
    ($Body | ConvertTo-Json -Depth 6 -Compress),
    [Text.UTF8Encoding]::new($false)
  )
  $curlPath = Join-Path $env:SystemRoot 'System32\curl.exe'
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $output = & $curlPath '--silent' '--show-error' '--ssl-revoke-best-effort' `
      '--connect-timeout' '5' '--max-time' '30' `
      '--request' 'POST' `
      '--url' "$($ticket.agentApiUrl)/trusted-device-enrollment/jobs/$($ticket.enrollmentId)/$Operation" `
      '--header' "Authorization: Bearer $Secret" `
      '--header' 'Content-Type: application/json' `
      '--data-binary' "@$requestPath" '--output' $responsePath `
      '--write-out' '%{http_code}' 2>&1
    $exitCode = $LASTEXITCODE
  } finally { $ErrorActionPreference = $previous }
  $statusText = ($output | Out-String).Trim()
  $responseBody = if (Test-Path -LiteralPath $responsePath) {
    [IO.File]::ReadAllText($responsePath)
  } else { '' }
  $status = 0
  if ($exitCode -ne 0 -or -not [int]::TryParse($statusText, [ref]$status)) {
    throw "Enrollment server request failed (exit $exitCode): $statusText"
  }
  if ($status -lt 200 -or $status -ge 300) {
    throw "Enrollment server returned HTTP ${status}: $responseBody"
  }
  if ([string]::IsNullOrWhiteSpace($responseBody)) { return $null }
  return $responseBody | ConvertFrom-Json
}

function Test-EnrollmentServer {
  $healthUrl = "$($ticket.agentApiUrl)/health"
  $healthResponsePath = Join-Path $temporaryDirectory 'enrollment-health-response.json'
  $curlPath = Join-Path $env:SystemRoot 'System32\curl.exe'
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $status = & $curlPath '--silent' '--show-error' '--ssl-revoke-best-effort' `
      '--connect-timeout' '5' '--max-time' '15' '--output' $healthResponsePath `
      '--write-out' '%{http_code}' $healthUrl 2>&1
    $exitCode = $LASTEXITCODE
  } finally { $ErrorActionPreference = $previous }
  if ($exitCode -ne 0 -or (($status | Out-String).Trim() -ne '200')) {
    throw "Enrollment server is not available at $healthUrl"
  }
}

function Install-LocalAgent(
  [string]$CertificateThumbprint,
  [string]$ServerCertificateThumbprint
) {
  Write-Output 'Installing the local trusted-workstation HTTPS agent.'
  $targetDirectory = Join-Path $env:LOCALAPPDATA 'PasswordManager'
  $targetScript = Join-Path $targetDirectory 'trusted-workstation-agent.ps1'
  $targetTokenHelper = Join-Path $targetDirectory 'trusted-workstation-token-auth.ps1'
  $targetTokenSetupHelper = Join-Path $targetDirectory 'token-setup-helper.ps1'
  $configPath = Join-Path $targetDirectory 'trusted-workstation-agent.json'
  $stdoutLog = Join-Path $targetDirectory 'trusted-workstation-agent.stdout.log'
  $stderrLog = Join-Path $targetDirectory 'trusted-workstation-agent.stderr.log'
  [void](New-Item -ItemType Directory -Path $targetDirectory -Force)
  Copy-Item -LiteralPath (Join-Path $packageRoot 'trusted-workstation-agent.ps1') -Destination $targetScript -Force
  Copy-Item -LiteralPath (Join-Path $packageRoot 'trusted-workstation-token-auth.ps1') -Destination $targetTokenHelper -Force
  Copy-Item -LiteralPath (Join-Path $packageRoot 'token-setup-helper.ps1') -Destination $targetTokenSetupHelper -Force
  [IO.File]::WriteAllText(
    $configPath,
    (@{
      deviceMtlsUrl = ([Uri][string]$ticket.deviceMtlsUrl).AbsoluteUri
      enrollmentAgentUrl = ([Uri][string]$ticket.agentApiUrl).AbsoluteUri.TrimEnd('/')
      certificateThumbprint = Get-NormalizedThumbprint $CertificateThumbprint
      serverCertificateThumbprint = Get-NormalizedThumbprint $ServerCertificateThumbprint
      port = 3546
    } | ConvertTo-Json -Compress),
    [Text.UTF8Encoding]::new($false)
  )
  $runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
  $command = "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$targetScript`" -ConfigPath `"$configPath`""
  [void](New-Item -Path $runKey -Force)
  New-ItemProperty -Path $runKey -Name 'PasswordManagerTrustedWorkstationAgent' -Value $command -PropertyType String -Force | Out-Null

  $listeners = @(Get-NetTCPConnection -State Listen -LocalPort 3546 -ErrorAction SilentlyContinue)
  $listenerProcessIds = @(
    $listeners |
      ForEach-Object { $_.OwningProcess } |
      Sort-Object -Unique
  )
  foreach ($ownerPid in $listenerProcessIds) {
    $owner = Get-CimInstance Win32_Process -Filter "ProcessId=$ownerPid" -ErrorAction Stop
    if (-not $owner.CommandLine -or $owner.CommandLine.IndexOf($targetScript, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
      throw "Port 3546 is already used by another process (PID $ownerPid)."
    }
    Stop-Process -Id $ownerPid -Force -ErrorAction Stop
  }

  Write-Output 'Starting the local trusted-workstation HTTPS agent.'
  $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$targetScript`" -ConfigPath `"$configPath`""
  $process = Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList $arguments `
    -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog -PassThru
  $ready = $false
  $healthDiagnostic = ''
  $healthResponsePath = Join-Path $temporaryDirectory 'local-agent-health.json'
  $curlPath = Join-Path $env:SystemRoot 'System32\curl.exe'
  Write-Output 'Waiting for the local trusted-workstation agent health check.'
  for ($attempt = 0; $attempt -lt 40; $attempt++) {
    Start-Sleep -Milliseconds 250
    if ($process.HasExited) { break }
    Remove-Item -LiteralPath $healthResponsePath -Force -ErrorAction SilentlyContinue
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
      $healthOutput = & $curlPath '--silent' '--show-error' '--ssl-revoke-best-effort' `
        '--connect-timeout' '1' '--max-time' '2' `
        '--output' $healthResponsePath '--write-out' '%{http_code}' `
        'https://localhost:3546/health' 2>&1
      $healthExitCode = $LASTEXITCODE
    } finally {
      $ErrorActionPreference = $previousPreference
    }
    $healthStatusText = ($healthOutput | Out-String).Trim()
    if ($healthExitCode -eq 0 -and $healthStatusText -eq '200' -and (Test-Path -LiteralPath $healthResponsePath)) {
      try {
        $health = [IO.File]::ReadAllText($healthResponsePath) | ConvertFrom-Json
        if ($health.status -eq 'ok') { $ready = $true; break }
      } catch {
        $healthDiagnostic = $_.Exception.Message
      }
    } elseif (-not [string]::IsNullOrWhiteSpace($healthStatusText)) {
      $healthDiagnostic = $healthStatusText
    }
  }
  if (-not $ready) {
    if (-not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
    $diagnostic = if (Test-Path -LiteralPath $stderrLog) { [IO.File]::ReadAllText($stderrLog).Trim() } else { '' }
    throw "The local trusted-workstation agent failed its health check. $diagnostic $healthDiagnostic"
  }
  Write-Output 'The local trusted-workstation agent health check succeeded.'
}

function Remove-OneTimeTicket {
  if (-not (Test-Path -LiteralPath $ticketPath -PathType Leaf)) { return }
  $length = (Get-Item -LiteralPath $ticketPath).Length
  if ($length -gt 0 -and $length -le 1MB) {
    [IO.File]::WriteAllBytes($ticketPath, [byte[]]::new([int]$length))
  }
  Remove-Item -LiteralPath $ticketPath -Force
}

function Write-ConsumedMarker {
  $marker = @{
    version = 1
    requestId = [string]$ticket.requestId
    enrollmentId = [string]$ticket.enrollmentId
    deviceId = [string]$ticket.deviceId
    consumedAt = [DateTimeOffset]::UtcNow.ToString('o')
  } | ConvertTo-Json
  [IO.File]::WriteAllText(
    $consumedMarkerPath,
    "$marker`r`n",
    [Text.UTF8Encoding]::new($false)
  )
}

try {
  if (Test-Path -LiteralPath $consumedMarkerPath -PathType Leaf) {
    throw 'This one-time enrollment package has already been used. Create and approve a new trusted-workstation request to enroll another device.'
  }
  $manifest = Assert-PackageIntegrity
  $ticket = [IO.File]::ReadAllText($ticketPath) | ConvertFrom-Json
  $expiresAt = [DateTimeOffset]::Parse([string]$ticket.expiresAt)
  if ($expiresAt -le [DateTimeOffset]::UtcNow) { throw 'The one-time enrollment package has expired.' }
  if ([string]$manifest.enrollmentId -ne [string]$ticket.enrollmentId) {
    throw 'The ticket does not belong to this signed enrollment package.'
  }
  if ($VerifyOnly) {
    Write-Output "Enrollment package signature and file checksums are valid. Expires: $($expiresAt.ToString('u'))"
    return
  }
  $reportSecret = [string]$ticket.enrollmentSecret
  [void](New-Item -ItemType Directory -Path $temporaryDirectory)
  Test-EnrollmentServer
  Assert-ReadyTpm

  $containerName = "pam-device-$($ticket.deviceId)"
  $infPath = Join-Path $temporaryDirectory 'device.inf'
  $csrPath = Join-Path $temporaryDirectory 'device.csr'
  $certificatePath = Join-Path $temporaryDirectory 'device.cer'
  $chainPath = Join-Path $temporaryDirectory 'device-chain.cer'
  $localAgentInfPath = Join-Path $temporaryDirectory 'local-agent.inf'
  $localAgentCsrPath = Join-Path $temporaryDirectory 'local-agent.csr'
  $localAgentCertificatePath = Join-Path $temporaryDirectory 'local-agent.cer'
  $localAgentChainPath = Join-Path $temporaryDirectory 'local-agent-chain.cer'
  $reuseExistingKey = $false
  $platformProvider = [Security.Cryptography.CngProvider]::new('Microsoft Platform Crypto Provider')
  try {
    $existingKey = [Security.Cryptography.CngKey]::Open($containerName, $platformProvider)
    try { $reuseExistingKey = $true } finally { $existingKey.Dispose() }
  } catch [Security.Cryptography.CryptographicException] {
    $reuseExistingKey = $false
  }
  $deviceKeyDirectives = if ($reuseExistingKey) {
    'UseExistingKeySet = TRUE'
  } else {
    @'
KeyLength = 2048
KeyAlgorithm = RSA
Exportable = FALSE
KeySpec = 1
'@
  }
  $inf = @"
[Version]
Signature="`$Windows NT`$"
[NewRequest]
Subject = "CN=$($ticket.deviceId).pam-device.corp.test"
ProviderName = "Microsoft Platform Crypto Provider"
KeyContainer = "$containerName"
$deviceKeyDirectives
MachineKeySet = FALSE
RequestType = PKCS10
HashAlgorithm = SHA256
KeyUsage = 0xa0
Silent = FALSE
[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.2
"@
  [IO.File]::WriteAllText($infPath, $inf, [Text.UTF8Encoding]::new($false))
  if ($reuseExistingKey) {
    Write-Output 'Reusing the non-exportable trusted-workstation key already present in TPM.'
  } else {
    Write-Output 'Creating a non-exportable trusted-workstation key in TPM.'
  }
  Invoke-CertreqNew -InfPath $infPath -CsrPath $csrPath -Description 'TPM key and CSR creation'
  $csrText = [IO.File]::ReadAllText($csrPath).Trim()
  if ($csrText -notmatch '^-----BEGIN') {
    $base64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($csrPath), [Base64FormattingOptions]::InsertLineBreaks)
    $csrText = "-----BEGIN CERTIFICATE REQUEST-----`r`n$base64`r`n-----END CERTIFICATE REQUEST-----`r`n"
  }
  $localAgentContainerName = "pam-local-agent-$($ticket.deviceId)"
  $reuseLocalAgentKey = $false
  try {
    $existingLocalAgentKey = [Security.Cryptography.CngKey]::Open($localAgentContainerName, $platformProvider)
    try { $reuseLocalAgentKey = $true } finally { $existingLocalAgentKey.Dispose() }
  } catch [Security.Cryptography.CryptographicException] {
    $reuseLocalAgentKey = $false
  }
  $localAgentKeyDirectives = if ($reuseLocalAgentKey) {
    'UseExistingKeySet = TRUE'
  } else {
    @'
KeyLength = 2048
KeyAlgorithm = RSA
Exportable = FALSE
KeySpec = 1
'@
  }
  $localAgentInf = @"
[Version]
Signature="`$Windows NT`$"
[NewRequest]
Subject = "CN=localhost"
ProviderName = "Microsoft Platform Crypto Provider"
KeyContainer = "$localAgentContainerName"
$localAgentKeyDirectives
MachineKeySet = FALSE
RequestType = PKCS10
HashAlgorithm = SHA256
KeyUsage = 0xa0
Silent = FALSE
[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.1
"@
  [IO.File]::WriteAllText($localAgentInfPath, $localAgentInf, [Text.UTF8Encoding]::new($false))
  if ($reuseLocalAgentKey) {
    Write-Output 'Reusing the non-exportable local-agent HTTPS key already present in TPM.'
  } else {
    Write-Output 'Creating a non-exportable local-agent HTTPS key in TPM.'
  }
  Invoke-CertreqNew -InfPath $localAgentInfPath -CsrPath $localAgentCsrPath -Description 'Local-agent TPM key and CSR creation'
  $localAgentCsrText = [IO.File]::ReadAllText($localAgentCsrPath).Trim()
  if ($localAgentCsrText -notmatch '^-----BEGIN') {
    $localAgentBase64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($localAgentCsrPath), [Base64FormattingOptions]::InsertLineBreaks)
    $localAgentCsrText = "-----BEGIN CERTIFICATE REQUEST-----`r`n$localAgentBase64`r`n-----END CERTIFICATE REQUEST-----`r`n"
  }
  $issued = Invoke-AgentApi 'csr' $reportSecret @{
    csrPem = $csrText
    localAgentCsrPem = $localAgentCsrText
  }
  $reportSecret = [string]$issued.runSecret
  [IO.File]::WriteAllText($chainPath, [string]$issued.certificateChain, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText($certificatePath, [string]$issued.certificate, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText($localAgentChainPath, [string]$issued.localAgentCertificateChain, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText($localAgentCertificatePath, [string]$issued.localAgentCertificate, [Text.UTF8Encoding]::new($false))
  Import-Certificate -FilePath $chainPath -CertStoreLocation Cert:\CurrentUser\CA -ErrorAction SilentlyContinue | Out-Null
  Import-Certificate -FilePath $localAgentChainPath -CertStoreLocation Cert:\CurrentUser\CA -ErrorAction SilentlyContinue | Out-Null
  & certreq.exe -user -accept $certificatePath | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'The device certificate could not be bound to the TPM key.' }
  & certreq.exe -user -accept $localAgentCertificatePath | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'The local-agent HTTPS certificate could not be bound to the TPM key.' }
  $serial = Get-NormalizedThumbprint ([string]$issued.device.certificateSerial)
  $installed = Get-ChildItem Cert:\CurrentUser\My | Where-Object {
    (Get-NormalizedThumbprint $_.SerialNumber) -eq $serial -and $_.HasPrivateKey
  } | Select-Object -First 1
  if (-not $installed) { throw 'The installed device certificate with its TPM private key was not found.' }
  $localAgentSerial = Get-NormalizedThumbprint ([string]$issued.localAgentCertificateSerial)
  $installedLocalAgentCertificate = Get-ChildItem Cert:\CurrentUser\My | Where-Object {
    (Get-NormalizedThumbprint $_.SerialNumber) -eq $localAgentSerial -and $_.HasPrivateKey
  } | Select-Object -First 1
  if (-not $installedLocalAgentCertificate) {
    throw 'The installed local-agent HTTPS certificate with its TPM private key was not found.'
  }
  $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($installed)
  try {
    $signature = $rsa.SignData(
      [Convert]::FromBase64String([string]$issued.challenge),
      [Security.Cryptography.HashAlgorithmName]::SHA256,
      [Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
  } finally { if ($rsa) { $rsa.Dispose() } }
  $completed = Invoke-AgentApi 'complete' $reportSecret @{
    challenge = [string]$issued.challenge
    signature = [Convert]::ToBase64String($signature)
  }
  $reportSecret = [string]$completed.reportSecret
  if (-not $reportSecret) { throw 'The enrollment server did not issue an installation report secret.' }
  Write-Output 'The server activated the trusted workstation. Completing the local-agent installation.'
  Install-LocalAgent `
    -CertificateThumbprint ([string]$installed.Thumbprint) `
    -ServerCertificateThumbprint ([string]$installedLocalAgentCertificate.Thumbprint)
  Write-Output 'Reporting successful local installation to the enrollment server.'
  [void](Invoke-AgentApi 'installed' $reportSecret @{})
  Remove-OneTimeTicket
  Write-ConsumedMarker
  Write-Output "Trusted workstation activated: $($completed.name)"
  Write-Output "Device ID: $($completed.id)"
  Write-Output 'The local agent is healthy and the one-time ticket was destroyed.'
} catch {
  $failure = $_.Exception.Message
  $transientServerFailure = $failure -match '^Enrollment server returned HTTP 5\d\d:'
  if (-not $transientServerFailure -and $ticket -and $reportSecret -and (Test-Path -LiteralPath $temporaryDirectory)) {
    try { [void](Invoke-AgentApi 'failed' $reportSecret @{ message = $failure }) } catch {}
  }
  if ($transientServerFailure) {
    Write-Warning 'The enrollment package remains usable until its expiration time. Fix the server and run this command again.'
  }
  throw
} finally {
  if (Test-Path -LiteralPath $temporaryDirectory) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force -ErrorAction SilentlyContinue
  }
  if ($transcriptStarted) {
    try { Stop-Transcript | Out-Null } catch {}
  }
}
