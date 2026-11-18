param(
  [string]$ApiUrl = 'https://localhost:3000',
  [string]$AdministratorCertificateThumbprint,
  [string]$DeviceCertificateThumbprint,
  [ValidateRange(1, 825)][int]$ValidityDays = 365
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Normalize-Thumbprint([string]$Value) {
  return ($Value -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
}

function Get-SanText($Certificate) {
  $san = $Certificate.Extensions |
    Where-Object { $_.Oid.Value -eq '2.5.29.17' } |
    Select-Object -First 1
  if ($san) { return $san.Format($false) }
  return ''
}

function Get-ClientAuthCertificate([string]$Thumbprint, [scriptblock]$Predicate) {
  $normalized = Normalize-Thumbprint $Thumbprint
  return Get-ChildItem Cert:\CurrentUser\My |
    Where-Object {
      $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) -and
      (-not $normalized -or (Normalize-Thumbprint $_.Thumbprint) -eq $normalized) -and
      (& $Predicate $_)
    } |
    Sort-Object NotAfter -Descending |
    Select-Object -First 1
}

$administrator = Get-ClientAuthCertificate $AdministratorCertificateThumbprint {
  param($certificate)
  (Get-SanText $certificate) -match 'urn:pam:user:admin[0-9._-]*'
}
if (-not $administrator) {
  throw 'A valid administrator ClientAuth certificate was not found. Pass -AdministratorCertificateThumbprint.'
}
$device = Get-ClientAuthCertificate $DeviceCertificateThumbprint {
  param($certificate)
  (Get-SanText $certificate) -match 'urn:pam:device:'
}
if (-not $device) {
  throw 'A valid trusted-workstation ClientAuth certificate was not found. Pass -DeviceCertificateThumbprint.'
}
$deviceSan = Get-SanText $device
$deviceMatch = [regex]::Match(
  $deviceSan,
  'urn:pam:device:([0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})',
  [Text.RegularExpressions.RegexOptions]::IgnoreCase
)
if (-not $deviceMatch.Success) { throw 'The device certificate has no valid device identifier.' }
$deviceId = $deviceMatch.Groups[1].Value.ToLowerInvariant()
$temporaryDirectory = Join-Path $env:TEMP "pam-local-agent-https-$([Guid]::NewGuid().ToString('N'))"

try {
  [void](New-Item -ItemType Directory -Path $temporaryDirectory)
  $infPath = Join-Path $temporaryDirectory 'local-agent.inf'
  $csrPath = Join-Path $temporaryDirectory 'local-agent.csr'
  $requestPath = Join-Path $temporaryDirectory 'request.json'
  $responsePath = Join-Path $temporaryDirectory 'response.json'
  $certificatePath = Join-Path $temporaryDirectory 'local-agent.cer'
  $chainPath = Join-Path $temporaryDirectory 'local-agent-chain.cer'
  $containerName = "pam-local-agent-$deviceId"
  $reuseExistingKey = $false
  $provider = [Security.Cryptography.CngProvider]::new('Microsoft Platform Crypto Provider')
  try {
    $existingKey = [Security.Cryptography.CngKey]::Open($containerName, $provider)
    try { $reuseExistingKey = $true } finally { $existingKey.Dispose() }
  } catch [Security.Cryptography.CryptographicException] {}
  $keyDirectives = if ($reuseExistingKey) {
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
Subject = "CN=localhost"
ProviderName = "Microsoft Platform Crypto Provider"
KeyContainer = "$containerName"
$keyDirectives
MachineKeySet = FALSE
RequestType = PKCS10
HashAlgorithm = SHA256
KeyUsage = 0xa0
Silent = FALSE
[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.1
"@
  [IO.File]::WriteAllText($infPath, $inf, [Text.UTF8Encoding]::new($false))
  $certreqOutput = & certreq.exe -user -new $infPath $csrPath 2>&1
  if ($LASTEXITCODE -ne 0) {
    throw "Local-agent TPM key and CSR creation failed: $(($certreqOutput | Out-String).Trim())"
  }
  $csr = [IO.File]::ReadAllText($csrPath).Trim()
  if ($csr -notmatch '^-----BEGIN') {
    $body = [Convert]::ToBase64String([IO.File]::ReadAllBytes($csrPath), [Base64FormattingOptions]::InsertLineBreaks)
    $csr = "-----BEGIN CERTIFICATE REQUEST-----`r`n$body`r`n-----END CERTIFICATE REQUEST-----`r`n"
  }
  [IO.File]::WriteAllText(
    $requestPath,
    (@{ csrPem = $csr; validityDays = $ValidityDays } | ConvertTo-Json -Compress),
    [Text.UTF8Encoding]::new($false)
  )
  $adminStorePath = "CurrentUser\MY\$(Normalize-Thumbprint $administrator.Thumbprint)"
  $curlOutput = & (Join-Path $env:SystemRoot 'System32\curl.exe') `
    '--silent' '--show-error' '--ssl-revoke-best-effort' '--tlsv1.2' '--tls-max' '1.2' `
    '--request' 'POST' '--url' "$($ApiUrl.TrimEnd('/'))/admin/trusted-devices/$deviceId/local-agent-certificate" `
    '--cert' $adminStorePath '--header' 'Content-Type: application/json' `
    '--data-binary' "@$requestPath" '--output' $responsePath '--write-out' '%{http_code}' 2>&1
  $curlExitCode = $LASTEXITCODE
  $statusText = ($curlOutput | Out-String).Trim()
  $responseBody = if (Test-Path -LiteralPath $responsePath) { [IO.File]::ReadAllText($responsePath) } else { '' }
  $status = 0
  if ($curlExitCode -ne 0 -or -not [int]::TryParse($statusText, [ref]$status)) {
    throw "Local-agent certificate request failed (curl=$curlExitCode): $statusText"
  }
  if ($status -lt 200 -or $status -ge 300) {
    throw "Local-agent certificate request returned HTTP ${status}: $responseBody"
  }
  $issued = $responseBody | ConvertFrom-Json
  [IO.File]::WriteAllText($chainPath, [string]$issued.certificateChain, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText($certificatePath, [string]$issued.certificate, [Text.UTF8Encoding]::new($false))
  Import-Certificate -FilePath $chainPath -CertStoreLocation Cert:\CurrentUser\CA -ErrorAction SilentlyContinue | Out-Null
  & certreq.exe -user -accept $certificatePath | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'The local-agent HTTPS certificate could not be bound to its TPM key.' }
  $serial = Normalize-Thumbprint ([string]$issued.certificateSerial)
  $installed = Get-ChildItem Cert:\CurrentUser\My | Where-Object {
    (Normalize-Thumbprint $_.SerialNumber) -eq $serial -and $_.HasPrivateKey
  } | Select-Object -First 1
  if (-not $installed) { throw 'The installed local-agent HTTPS certificate with its TPM key was not found.' }
  $configPath = Join-Path $env:LOCALAPPDATA 'PasswordManager\trusted-workstation-agent.json'
  if (Test-Path -LiteralPath $configPath -PathType Leaf) {
    $configuration = [IO.File]::ReadAllText($configPath) | ConvertFrom-Json
    $configuration | Add-Member -NotePropertyName serverCertificateThumbprint `
      -NotePropertyValue (Normalize-Thumbprint $installed.Thumbprint) -Force
    [IO.File]::WriteAllText($configPath, ($configuration | ConvertTo-Json -Compress), [Text.UTF8Encoding]::new($false))
  }
  Write-Output "Local-agent HTTPS certificate installed for device $deviceId."
  Write-Output "Server certificate thumbprint: $(Normalize-Thumbprint $installed.Thumbprint)"
  Write-Output 'Restart the project or the installed local agent to activate HTTPS.'
} finally {
  if (Test-Path -LiteralPath $temporaryDirectory) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force -ErrorAction SilentlyContinue
  }
}
