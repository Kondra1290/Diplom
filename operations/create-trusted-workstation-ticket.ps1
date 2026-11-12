param(
  [string]$ApiUrl = 'https://192.168.56.1:3000',
  [string]$DeviceMtlsUrl = 'https://192.168.56.1:3545/device-auth/start',
  [Parameter(Mandatory=$true)][string]$Name,
  [string]$OutputPath = (Join-Path $PSScriptRoot '..\tmp\trusted-device-ticket.json'),
  [ValidateRange(1, 825)][int]$ValidityDays = 365,
  [string]$AdministratorCertificateThumbprint,
  [string]$DeviceCertificateThumbprint
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Find-Certificate([string]$thumbprint, [scriptblock]$predicate) {
  $certificates = Get-ChildItem Cert:\CurrentUser\My
  if ($thumbprint) {
    $normalized = $thumbprint -replace '[^0-9A-Fa-f]', ''
    $certificates = $certificates | Where-Object {
      ($_.Thumbprint -replace '[^0-9A-Fa-f]', '') -eq $normalized
    }
  }
  return $certificates | Where-Object $predicate |
    Sort-Object `
      @{ Expression = { [int]($_.Subject -match '\.pam-token\.corp\.test') }; Descending = $true }, `
      @{ Expression = 'NotAfter'; Descending = $true } |
    Select-Object -First 1
}

function Test-CertificateEnhancedKeyUsage($certificate, [string]$oid) {
  foreach ($extension in $certificate.Extensions) {
    if ($extension -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
      foreach ($usage in $extension.EnhancedKeyUsages) {
        if ($usage.Value -eq $oid) { return $true }
      }
    }
  }
  return $false
}

function Get-PamUserSanIdentity($certificate) {
  $san = $certificate.Extensions |
    Where-Object { $_.Oid.Value -eq '2.5.29.17' } |
    Select-Object -First 1
  if (-not $san) { return $null }
  $matches = [regex]::Matches(
    $san.Format($false),
    'urn:pam:user:([a-z0-9][a-z0-9._-]{0,63})',
    [Text.RegularExpressions.RegexOptions]::IgnoreCase
  )
  if ($matches.Count -ne 1) { return $null }
  return $matches[0].Groups[1].Value.ToLowerInvariant()
}

function Test-PamDeviceSan($certificate) {
  $san = $certificate.Extensions |
    Where-Object { $_.Oid.Value -eq '2.5.29.17' } |
    Select-Object -First 1
  if (-not $san) { return $false }
  return [regex]::Matches(
    $san.Format($false),
    'urn:pam:device:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}',
    [Text.RegularExpressions.RegexOptions]::IgnoreCase
  ).Count -eq 1
}

$admin = Find-Certificate $AdministratorCertificateThumbprint {
  $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) -and
  (Get-PamUserSanIdentity $_) -eq 'admin1' -and
  (Test-CertificateEnhancedKeyUsage $_ '1.3.6.1.5.5.7.3.2')
}
$device = Find-Certificate $DeviceCertificateThumbprint {
  $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) -and
  (Test-PamDeviceSan $_)
}
if (-not $admin) { throw 'A valid administrator ClientAuth certificate was not found.' }
if (-not $device) { throw 'An active trusted-device certificate was not found.' }

$curlPath = Join-Path $env:SystemRoot 'System32\curl.exe'
if (-not (Test-Path -LiteralPath $curlPath -PathType Leaf)) {
  throw 'Windows curl.exe is required for trusted-workstation enrollment.'
}
$temporaryDirectory = Join-Path $env:TEMP "pam-device-ticket-$([Guid]::NewGuid().ToString('N'))"
$cookiePath = Join-Path $temporaryDirectory 'cookies.txt'

function Invoke-MtlsRequest {
  param(
    [Parameter(Mandatory=$true)][string]$Url,
    [Parameter(Mandatory=$true)]$Certificate,
    [ValidateSet('GET', 'POST')][string]$Method = 'GET',
    [string]$BodyPath,
    [switch]$AcceptJson
  )
  $requestId = [Guid]::NewGuid().ToString('N')
  $headerPath = Join-Path $temporaryDirectory "$requestId-headers.txt"
  $responsePath = Join-Path $temporaryDirectory "$requestId-response.txt"
  $certificateStorePath = "CurrentUser\MY\$(($Certificate.Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant())"
  $arguments = @(
    '--silent', '--show-error', '--tlsv1.2', '--ssl-revoke-best-effort',
    '--max-time', '30', '--request', $Method, '--url', $Url,
    '--cert', $certificateStorePath,
    '--cookie', $cookiePath, '--cookie-jar', $cookiePath,
    '--dump-header', $headerPath, '--output', $responsePath,
    '--write-out', '%{http_code}'
  )
  if ($BodyPath) {
    $arguments += @(
      '--header', 'Accept: application/json',
      '--header', 'Content-Type: application/json',
      '--data-binary', "@$BodyPath"
    )
  }
  if ($AcceptJson) {
    $arguments += @('--header', 'Accept: application/json')
  }
  $previous = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    $output = & $curlPath @arguments 2>&1
    $exitCode = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previous
  }
  $curlText = ($output | Out-String).Trim()
  $status = 0
  if ($exitCode -ne 0 -or -not [int]::TryParse($curlText, [ref]$status)) {
    throw "mTLS request to $Url failed (curl exit $exitCode): $curlText"
  }
  $body = if (Test-Path -LiteralPath $responsePath) {
    [IO.File]::ReadAllText($responsePath)
  } else { '' }
  $location = if (Test-Path -LiteralPath $headerPath) {
    Get-Content -LiteralPath $headerPath | Where-Object { $_ -match '^Location:\s*(.+?)\s*$' } |
      ForEach-Object { $matches[1] } | Select-Object -Last 1
  } else { $null }
  return [pscustomobject]@{
    Status = $status
    Body = $body
    Location = $location
  }
}

try {
  [void](New-Item -ItemType Directory -Path $temporaryDirectory)
  [IO.File]::WriteAllText($cookiePath, '', [Text.UTF8Encoding]::new($false))
  $grantResponse = Invoke-MtlsRequest -Url $DeviceMtlsUrl -Certificate $device -AcceptJson
  if ($grantResponse.Status -ne 200) {
    throw "Device contour returned HTTP $($grantResponse.Status): $($grantResponse.Body)"
  }
  $grantPayload = $grantResponse.Body | ConvertFrom-Json
  if (-not $grantPayload.loginUrl -or -not $grantPayload.grant) {
    throw 'Device contour did not return a login URL and one-time grant.'
  }
  $grantBodyPath = Join-Path $temporaryDirectory 'device-login.json'
  [IO.File]::WriteAllText(
    $grantBodyPath,
    (@{ grant = [string]$grantPayload.grant } | ConvertTo-Json -Compress),
    [Text.UTF8Encoding]::new($false)
  )
  $loginResponse = Invoke-MtlsRequest `
    -Url ([string]$grantPayload.loginUrl) `
    -Certificate $admin `
    -Method POST `
    -BodyPath $grantBodyPath
  if ($loginResponse.Status -ne 303) {
    throw "User contour returned HTTP $($loginResponse.Status): $($loginResponse.Body)"
  }
  $json = @{ name = $Name; validityDays = $ValidityDays } |
    ConvertTo-Json -Compress
  $requestPath = Join-Path $temporaryDirectory 'ticket-request.json'
  [IO.File]::WriteAllText($requestPath, $json, [Text.UTF8Encoding]::new($false))
  $response = Invoke-MtlsRequest `
    -Url "$($ApiUrl.TrimEnd('/'))/admin/trusted-devices/enrollment-ticket" `
    -Certificate $admin `
    -Method POST `
    -BodyPath $requestPath
  if ($response.Status -lt 200 -or $response.Status -ge 300) {
    throw "Ticket API returned HTTP $($response.Status): $($response.Body)"
  }
  $resolvedOutput = [IO.Path]::GetFullPath($OutputPath)
  [void](New-Item -ItemType Directory -Path (Split-Path -Parent $resolvedOutput) -Force)
  [IO.File]::WriteAllText($resolvedOutput, $response.Body, [Text.UTF8Encoding]::new($false))
  Write-Output "One-time workstation ticket created: $resolvedOutput"
  Write-Output 'Transfer it to the target VM and use it within 15 minutes.'
} finally {
  if (Test-Path -LiteralPath $temporaryDirectory) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force -ErrorAction SilentlyContinue
  }
}
