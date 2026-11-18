param([Parameter(Mandatory=$true)][string]$TicketPath)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$resolvedTicketPath = (Resolve-Path -LiteralPath $TicketPath).Path
$ticket = [IO.File]::ReadAllText($resolvedTicketPath) | ConvertFrom-Json
$temporaryDirectory = Join-Path $env:TEMP "pam-device-ticket-$([Guid]::NewGuid().ToString('N'))"
$containerName = "pam-device-$($ticket.deviceId)"

function Invoke-AgentApi([string]$operation, [string]$secret, [hashtable]$body) {
  $requestPath = Join-Path $temporaryDirectory "api-$operation-request.json"
  $responsePath = Join-Path $temporaryDirectory "api-$operation-response.json"
  [IO.File]::WriteAllText(
    $requestPath,
    ($body | ConvertTo-Json -Depth 6 -Compress),
    [Text.UTF8Encoding]::new($false)
  )
  $curlPath = Join-Path $env:SystemRoot 'System32\curl.exe'
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $output = & $curlPath '--silent' '--show-error' '--ssl-revoke-best-effort' `
      '--request' 'POST' `
      '--url' "$($ticket.agentApiUrl)/trusted-device-enrollment/jobs/$($ticket.enrollmentId)/$operation" `
      '--header' "Authorization: Bearer $secret" `
      '--header' 'Content-Type: application/json' `
      '--data-binary' "@$requestPath" '--output' $responsePath `
      '--write-out' '%{http_code}' 2>&1
    $exitCode = $LASTEXITCODE
  } finally { $ErrorActionPreference = $previous }
  $text = ($output | Out-String).Trim()
  $responseBody = if (Test-Path -LiteralPath $responsePath) {
    [IO.File]::ReadAllText($responsePath)
  } else { '' }
  $status = 0
  if ($exitCode -ne 0 -or -not [int]::TryParse($text, [ref]$status)) {
    throw "Enrollment agent TLS request failed (exit $exitCode): $text"
  }
  if ($status -lt 200 -or $status -ge 300) {
    throw "Enrollment agent returned HTTP ${status}: $responseBody"
  }
  return $responseBody | ConvertFrom-Json
}

try {
  [void](New-Item -ItemType Directory -Path $temporaryDirectory)
  $caPath = Join-Path $temporaryDirectory 'server-ca.cer'
  [IO.File]::WriteAllBytes($caPath, [Convert]::FromBase64String($ticket.serverCaBase64))
  Import-Certificate -FilePath $caPath -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
  $infPath = Join-Path $temporaryDirectory 'device.inf'
  $csrPath = Join-Path $temporaryDirectory 'device.csr'
  $certificatePath = Join-Path $temporaryDirectory 'device.cer'
  $chainPath = Join-Path $temporaryDirectory 'device-chain.cer'
  $localAgentInfPath = Join-Path $temporaryDirectory 'local-agent.inf'
  $localAgentCsrPath = Join-Path $temporaryDirectory 'local-agent.csr'
  $localAgentCertificatePath = Join-Path $temporaryDirectory 'local-agent.cer'
  $localAgentChainPath = Join-Path $temporaryDirectory 'local-agent-chain.cer'
  $inf = @"
[Version]
Signature="`$Windows NT`$"
[NewRequest]
Subject = "CN=$($ticket.deviceId).pam-device.corp.test"
KeyLength = 2048
KeyAlgorithm = RSA
ProviderName = "Microsoft Platform Crypto Provider"
KeyContainer = "$containerName"
MachineKeySet = FALSE
Exportable = FALSE
KeySpec = 1
RequestType = PKCS10
HashAlgorithm = SHA256
KeyUsage = 0xa0
Silent = FALSE
[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.2
"@
  [IO.File]::WriteAllText($infPath, $inf, [Text.UTF8Encoding]::new($false))
  Write-Output 'Creating a non-exportable workstation key in TPM.'
  & certreq.exe -user -new $infPath $csrPath | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'TPM key and CSR creation failed.' }
  $csrText = [IO.File]::ReadAllText($csrPath).Trim()
  if ($csrText -notmatch '^-----BEGIN') {
    $base64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($csrPath), [Base64FormattingOptions]::InsertLineBreaks)
    $csrText = "-----BEGIN CERTIFICATE REQUEST-----`r`n$base64`r`n-----END CERTIFICATE REQUEST-----`r`n"
  }
  $localAgentContainerName = "pam-local-agent-$($ticket.deviceId)"
  $localAgentInf = @"
[Version]
Signature="`$Windows NT`$"
[NewRequest]
Subject = "CN=localhost"
KeyLength = 2048
KeyAlgorithm = RSA
ProviderName = "Microsoft Platform Crypto Provider"
KeyContainer = "$localAgentContainerName"
MachineKeySet = FALSE
Exportable = FALSE
KeySpec = 1
RequestType = PKCS10
HashAlgorithm = SHA256
KeyUsage = 0xa0
Silent = FALSE
[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.1
"@
  [IO.File]::WriteAllText($localAgentInfPath, $localAgentInf, [Text.UTF8Encoding]::new($false))
  Write-Output 'Creating a non-exportable local-agent HTTPS key in TPM.'
  & certreq.exe -user -new $localAgentInfPath $localAgentCsrPath | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Local-agent TPM key and CSR creation failed.' }
  $localAgentCsrText = [IO.File]::ReadAllText($localAgentCsrPath).Trim()
  if ($localAgentCsrText -notmatch '^-----BEGIN') {
    $localAgentBase64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($localAgentCsrPath), [Base64FormattingOptions]::InsertLineBreaks)
    $localAgentCsrText = "-----BEGIN CERTIFICATE REQUEST-----`r`n$localAgentBase64`r`n-----END CERTIFICATE REQUEST-----`r`n"
  }
  $issued = Invoke-AgentApi 'csr' ([string]$ticket.enrollmentSecret) @{
    csrPem = $csrText
    localAgentCsrPem = $localAgentCsrText
  }
  [IO.File]::WriteAllText($chainPath, [string]$issued.certificateChain, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText($certificatePath, [string]$issued.certificate, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText($localAgentChainPath, [string]$issued.localAgentCertificateChain, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText($localAgentCertificatePath, [string]$issued.localAgentCertificate, [Text.UTF8Encoding]::new($false))
  Import-Certificate -FilePath $chainPath -CertStoreLocation Cert:\CurrentUser\CA -ErrorAction SilentlyContinue | Out-Null
  Import-Certificate -FilePath $localAgentChainPath -CertStoreLocation Cert:\CurrentUser\CA -ErrorAction SilentlyContinue | Out-Null
  & certreq.exe -user -accept $certificatePath | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Device certificate could not be bound to the TPM key.' }
  & certreq.exe -user -accept $localAgentCertificatePath | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Local-agent HTTPS certificate could not be bound to the TPM key.' }
  $serial = ([string]$issued.device.certificateSerial -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
  $installed = Get-ChildItem Cert:\CurrentUser\My | Where-Object {
    (($_.SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -eq $serial) -and $_.HasPrivateKey
  } | Select-Object -First 1
  if (-not $installed) { throw 'Installed device certificate with private key was not found.' }
  $localAgentSerial = ([string]$issued.localAgentCertificateSerial -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
  $installedLocalAgentCertificate = Get-ChildItem Cert:\CurrentUser\My | Where-Object {
    (($_.SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -eq $localAgentSerial) -and $_.HasPrivateKey
  } | Select-Object -First 1
  if (-not $installedLocalAgentCertificate) { throw 'Installed local-agent HTTPS certificate with private key was not found.' }
  $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($installed)
  try {
    $signature = $rsa.SignData(
      [Convert]::FromBase64String([string]$issued.challenge),
      [Security.Cryptography.HashAlgorithmName]::SHA256,
      [Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
  } finally { $rsa.Dispose() }
  $completed = Invoke-AgentApi 'complete' ([string]$issued.runSecret) @{
    challenge = [string]$issued.challenge
    signature = [Convert]::ToBase64String($signature)
  }
  & (Join-Path $PSScriptRoot 'install-trusted-workstation-agent.ps1') `
    -DeviceMtlsUrl ([string]$ticket.deviceMtlsUrl) `
    -CertificateThumbprint ([string]$installed.Thumbprint) `
    -ServerCertificateThumbprint ([string]$installedLocalAgentCertificate.Thumbprint)
  Remove-Item -LiteralPath $resolvedTicketPath -Force
  Write-Output "Trusted workstation activated: $($completed.name)"
  Write-Output "Device ID: $($completed.id)"
  Write-Output 'The one-time ticket was deleted.'
} finally {
  if (Test-Path -LiteralPath $temporaryDirectory) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force -ErrorAction SilentlyContinue
  }
}
