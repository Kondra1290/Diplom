param(
  [string]$DeviceMtlsUrl = 'https://localhost:3545/device-auth/start',
  [ValidateRange(1024, 65535)]
  [int]$Port = 3546,
  [string]$CertificateThumbprint,
  [string]$ServerCertificateThumbprint,
  [string]$ConfigPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$securityModulePath = Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1'
Import-Module $securityModulePath -ErrorAction Stop

if ($ConfigPath) {
  $resolvedConfigPath = (Resolve-Path -LiteralPath $ConfigPath).Path
  $configuration = [IO.File]::ReadAllText($resolvedConfigPath) | ConvertFrom-Json
  if ($configuration.deviceMtlsUrl) {
    $DeviceMtlsUrl = [string]$configuration.deviceMtlsUrl
  }
  if ($configuration.port) {
    $Port = [int]$configuration.port
  }
  if ($configuration.certificateThumbprint) {
    $CertificateThumbprint = [string]$configuration.certificateThumbprint
  }
  if ($configuration.serverCertificateThumbprint) {
    $ServerCertificateThumbprint = [string]$configuration.serverCertificateThumbprint
  }
}

$deviceUri = [Uri]$DeviceMtlsUrl
if (
  $deviceUri.Scheme -ne 'https' -or
  $deviceUri.UserInfo -or
  $deviceUri.AbsolutePath -ne '/device-auth/start'
) {
  throw 'DeviceMtlsUrl must be an HTTPS /device-auth/start URL without user information.'
}

function Test-ClientAuthenticationEku($certificate) {
  foreach ($extension in $certificate.Extensions) {
    if ($extension -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
      foreach ($usage in $extension.EnhancedKeyUsages) {
        if ($usage.Value -eq '1.3.6.1.5.5.7.3.2') { return $true }
      }
    }
  }
  return $false
}

function Test-ServerAuthenticationEku($certificate) {
  foreach ($extension in $certificate.Extensions) {
    if ($extension -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
      foreach ($usage in $extension.EnhancedKeyUsages) {
        if ($usage.Value -eq '1.3.6.1.5.5.7.3.1') { return $true }
      }
    }
  }
  return $false
}

function Get-LocalAgentServerCertificate {
  $normalizedThumbprint = $ServerCertificateThumbprint -replace '[^0-9A-Fa-f]', ''
  foreach ($storePath in @('Cert:\CurrentUser\My', 'Cert:\LocalMachine\My')) {
    $candidates = @(
      Get-ChildItem $storePath -ErrorAction SilentlyContinue | Where-Object {
        $san = $_.Extensions |
          Where-Object { $_.Oid.Value -eq '2.5.29.17' } |
          Select-Object -First 1
        $sanText = if ($san) { $san.Format($false) } else { '' }
        $_.HasPrivateKey -and
        $_.NotBefore -le (Get-Date) -and
        $_.NotAfter -gt (Get-Date) -and
        (Test-ServerAuthenticationEku $_) -and
        $sanText -match '(?i)localhost' -and
        (
          -not $normalizedThumbprint -or
          (($_.Thumbprint -replace '[^0-9A-Fa-f]', '') -eq $normalizedThumbprint)
        )
      } | Sort-Object NotAfter -Descending
    )
    if ($candidates.Count -gt 0) { return $candidates[0] }
  }
  throw 'A valid localhost ServerAuth certificate with a private key was not found for the local HTTPS agent.'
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
  $matches = [regex]::Matches(
    $san.Format($false),
    'urn:pam:device:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}',
    [Text.RegularExpressions.RegexOptions]::IgnoreCase
  )
  return $matches.Count -eq 1
}

function Get-DeviceCertificates {
  $normalizedThumbprint = $CertificateThumbprint -replace '[^0-9A-Fa-f]', ''
  $store = [Security.Cryptography.X509Certificates.X509Store]::new(
    [Security.Cryptography.X509Certificates.StoreName]::My,
    [Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
  )
  try {
    $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
    $matches = @(
      foreach ($certificate in $store.Certificates) {
        if (
          $certificate.HasPrivateKey -and
          $certificate.NotAfter -gt (Get-Date) -and
          (Test-PamDeviceSan $certificate) -and
          (Test-ClientAuthenticationEku $certificate) -and
          (
            -not $normalizedThumbprint -or
            (($certificate.Thumbprint -replace '[^0-9A-Fa-f]', '') -eq $normalizedThumbprint)
          )
        ) {
          [pscustomobject]@{
            Subject = $certificate.Subject
            Thumbprint = $certificate.Thumbprint
            NotAfter = $certificate.NotAfter
          }
        }
      }
    )
    return @($matches | Sort-Object NotAfter -Descending)
  } finally {
    $store.Close()
    $store.Dispose()
  }
}

function Invoke-DeviceMtls {
  $curlPath = Join-Path $env:SystemRoot 'System32\curl.exe'
  if (-not (Test-Path -LiteralPath $curlPath -PathType Leaf)) {
    throw 'Windows curl.exe is required by the trusted-workstation agent.'
  }

  $certificates = @(Get-DeviceCertificates)
  if ($certificates.Count -eq 0) {
    throw 'A valid trusted-workstation certificate with a private key was not found.'
  }

  $failures = @()
  foreach ($certificate in $certificates) {
    $responsePath = Join-Path $env:TEMP "pam-device-agent-$([Guid]::NewGuid().ToString('N')).json"
    $storePath = "CurrentUser\MY\$(($certificate.Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant())"
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
      $output = & $curlPath `
        '--silent' '--show-error' '--ssl-revoke-best-effort' `
        '--tlsv1.2' '--tls-max' '1.2' '--connect-timeout' '5' '--max-time' '25' `
        '--request' 'GET' '--url' $deviceUri.AbsoluteUri `
        '--cert' $storePath '--header' 'Accept: application/json' `
        '--output' $responsePath '--write-out' '%{http_code}' 2>&1
      $exitCode = $LASTEXITCODE
    } finally {
      $ErrorActionPreference = $previousPreference
    }

    try {
      $curlText = ($output | Out-String).Trim()
      $status = 0
      $body = if (Test-Path -LiteralPath $responsePath) {
        [IO.File]::ReadAllText($responsePath)
      } else { '' }
      if (
        $exitCode -eq 0 -and
        [int]::TryParse($curlText, [ref]$status) -and
        $status -eq 200
      ) {
        $payload = $body | ConvertFrom-Json
        if (-not $payload.loginUrl -or -not $payload.browserLoginUrl -or -not $payload.grant) {
          throw 'The device contour returned an incomplete grant response.'
        }
        return $payload
      }
      $failures += "$($certificate.Subject): curl=$exitCode http=$status $curlText $body"
    } finally {
      Remove-Item -LiteralPath $responsePath -Force -ErrorAction SilentlyContinue
    }
  }

  throw "No trusted-workstation certificate was accepted. $($failures -join ' | ')"
}

function Get-UserCertificates {
  param([string[]]$AllowedSerialNumbers)
  $allowedSerials = @{}
  foreach ($serialNumber in @($AllowedSerialNumbers)) {
    $normalizedSerial = ([string]$serialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($normalizedSerial) { $allowedSerials[$normalizedSerial] = $true }
  }
  $store = [Security.Cryptography.X509Certificates.X509Store]::new(
    [Security.Cryptography.X509Certificates.StoreName]::My,
    [Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
  )
  try {
    $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
    $matches = @(
      foreach ($certificate in $store.Certificates) {
        $userIdentity = Get-PamUserSanIdentity $certificate
        if (
          $certificate.HasPrivateKey -and
          $certificate.NotAfter -gt (Get-Date) -and
          $null -ne $userIdentity -and
          (Test-ClientAuthenticationEku $certificate) -and
          $allowedSerials.ContainsKey((([string]$certificate.SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()))
        ) {
          [pscustomobject]@{
            UserIdentity = $userIdentity
            Subject = [string]$certificate.Subject
            Issuer = [string]$certificate.Issuer
            Thumbprint = (($certificate.Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant())
            SerialNumber = (([string]$certificate.SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant())
            NotAfter = $certificate.NotAfter
          }
        }
      }
    )
    return @($matches | Sort-Object UserIdentity, NotAfter -Descending)
  } finally {
    $store.Close()
    $store.Dispose()
  }
}

function Get-UserCertificateByThumbprint([string]$Thumbprint) {
  $normalizedThumbprint = ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
  $store = [Security.Cryptography.X509Certificates.X509Store]::new(
    [Security.Cryptography.X509Certificates.StoreName]::My,
    [Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
  )
  try {
    $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
    foreach ($certificate in $store.Certificates) {
      if ((($certificate.Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()) -eq $normalizedThumbprint) {
        if ($null -eq (Get-PamUserSanIdentity $certificate)) {
          throw 'The selected user certificate does not contain one valid PAM user URI SAN.'
        }
        return $certificate
      }
    }
  } finally {
    $store.Close()
    $store.Dispose()
  }
  throw 'The selected user certificate is no longer present in CurrentUser\My.'
}

function Invoke-UserMtls {
  param(
    [Parameter(Mandatory)][string]$Url,
    [Parameter(Mandatory)][string]$Grant,
    [Parameter(Mandatory)][string]$Thumbprint
  )
  $certificate = Get-UserCertificateByThumbprint $Thumbprint
  $providerName = try {
    [string]$certificate.PrivateKey.CspKeyContainerInfo.ProviderName
  } catch { '' }
  if (
    $providerName -match '(?i)rutoken|aktiv|smart\s*card' -or
    $certificate.Subject -match '(?i)(?:^|,)\s*CN=[^,]+\.pam-token\.corp\.test(?:,|$)'
  ) {
    return Invoke-InteractiveHardwareUserMtls -Url $Url -Grant $Grant -Thumbprint $Thumbprint
  }

  $curlPath = Join-Path $env:SystemRoot 'System32\curl.exe'
  $responsePath = Join-Path $env:TEMP "pam-user-agent-$([Guid]::NewGuid().ToString('N')).json"
  $storePath = "CurrentUser\MY\$Thumbprint"
  $arguments = @(
    '--silent', '--show-error', '--ssl-revoke-best-effort',
    '--tlsv1.2', '--tls-max', '1.2', '--connect-timeout', '5', '--max-time', '30',
    '--request', 'POST', '--url', $Url, '--cert', $storePath,
    '--header', 'Accept:application/json',
    '--header', 'Content-Type:application/x-www-form-urlencoded',
    '--data-urlencode', "grant=$Grant",
    '--output', $responsePath, '--write-out', '%{http_code}'
  )
  $process = $null
  try {
    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $curlPath
    $startInfo.Arguments = (($arguments | ForEach-Object { ConvertTo-NativeArgument ([string]$_) }) -join ' ')
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    if (-not $process.Start()) { throw 'Failed to start Windows curl.exe.' }
    if (-not $process.WaitForExit(35000)) {
      $process.Kill()
      $process.WaitForExit()
      throw 'The selected certificate did not respond within 35 seconds. Insert or unlock the hardware token and try again.'
    }
    $process.WaitForExit()
    $exitCode = $process.ExitCode
    $stdout = $process.StandardOutput.ReadToEnd()
    $stderr = $process.StandardError.ReadToEnd()
    $curlText = ($stdout + ' ' + $stderr).Trim()
    $status = 0
    $body = if (Test-Path -LiteralPath $responsePath) {
      [IO.File]::ReadAllText($responsePath)
    } else { '' }
    if (
      $exitCode -ne 0 -or
      -not [int]::TryParse($curlText, [ref]$status) -or
      $status -ne 200
    ) {
      throw "User certificate was rejected (curl=$exitCode http=$status). $curlText $body"
    }
    $payload = $body | ConvertFrom-Json
    if (-not $payload.sessionToken) {
      throw 'The user mTLS contour returned an incomplete session response.'
    }
    return $payload
  } finally {
    Remove-Item -LiteralPath $responsePath -Force -ErrorAction SilentlyContinue
    if ($process) { $process.Dispose() }
  }
}

function Invoke-InteractiveHardwareUserMtls {
  param(
    [Parameter(Mandatory)][string]$Url,
    [Parameter(Mandatory)][string]$Grant,
    [Parameter(Mandatory)][string]$Thumbprint
  )
  $helperPath = Join-Path $PSScriptRoot 'trusted-workstation-token-auth.ps1'
  if (-not (Test-Path -LiteralPath $helperPath -PathType Leaf)) {
    throw 'The hardware-token authentication helper is not installed. Reinstall the trusted-workstation agent.'
  }
  $responsePath = Join-Path $env:TEMP "pam-token-agent-$([Guid]::NewGuid().ToString('N')).json"
  $statusPath = Join-Path $env:TEMP "pam-token-agent-$([Guid]::NewGuid().ToString('N')).status"
  $errorPath = Join-Path $env:TEMP "pam-token-agent-$([Guid]::NewGuid().ToString('N')).error"
  $arguments = @(
    '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $helperPath,
    '-Url', $Url, '-Grant', $Grant, '-Thumbprint', $Thumbprint,
    '-ResponsePath', $responsePath, '-StatusPath', $statusPath, '-ErrorPath', $errorPath
  )
  $process = $null
  try {
    $startInfo = [Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')
    $startInfo.Arguments = (($arguments | ForEach-Object { ConvertTo-NativeArgument ([string]$_) }) -join ' ')
    $startInfo.UseShellExecute = $true
    $startInfo.WindowStyle = [Diagnostics.ProcessWindowStyle]::Normal
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    if (-not $process.Start()) { throw 'Failed to start the hardware-token authentication helper.' }
    if (-not $process.WaitForExit(50000)) {
      $process.Kill()
      $process.WaitForExit()
      $helperState = if (Test-Path -LiteralPath $errorPath) { [IO.File]::ReadAllText($errorPath).Trim() } else { 'The helper did not report its state.' }
      throw "The hardware token did not respond within 50 seconds. $helperState Insert the token, enter its PIN in the opened window and try again."
    }
    $process.WaitForExit()
    $statusText = if (Test-Path -LiteralPath $statusPath) { [IO.File]::ReadAllText($statusPath).Trim() } else { '0' }
    $status = 0
    [void][int]::TryParse($statusText, [ref]$status)
    $body = if (Test-Path -LiteralPath $responsePath) { [IO.File]::ReadAllText($responsePath) } else { '' }
    $errorText = if (Test-Path -LiteralPath $errorPath) { [IO.File]::ReadAllText($errorPath).Trim() } else { '' }
    if ($process.ExitCode -ne 0 -or $status -ne 200) {
      throw "Hardware-token certificate was rejected (exit=$($process.ExitCode) http=$status). $errorText $body"
    }
    $payload = $body | ConvertFrom-Json
    if (-not $payload.sessionToken) {
      throw 'The user mTLS contour returned an incomplete session response.'
    }
    return $payload
  } finally {
    Remove-Item -LiteralPath $responsePath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $statusPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $errorPath -Force -ErrorAction SilentlyContinue
    if ($process) { $process.Dispose() }
  }
}

function Invoke-TokenPresence {
  param(
    [Parameter(Mandatory)][string]$Url,
    [Parameter(Mandatory)][string]$PresenceToken,
    [Parameter(Mandatory)][string]$Thumbprint
  )

  # Opening a new mTLS connection forces the token provider to use the
  # selected private key. A certificate that remains cached in Windows after
  # physical removal therefore cannot keep the server-side lease alive.
  [void](Get-UserCertificateByThumbprint $Thumbprint)
  $curlPath = Join-Path $env:SystemRoot 'System32\curl.exe'
  $storePath = "CurrentUser\MY\$Thumbprint"
  $arguments = @(
    '--silent', '--show-error', '--ssl-revoke-best-effort',
    '--tlsv1.2', '--tls-max', '1.2', '--connect-timeout', '3', '--max-time', '5',
    '--request', 'POST', '--url', $Url, '--cert', $storePath,
    '--header', 'Accept:application/json',
    '--header', 'Content-Type:application/x-www-form-urlencoded',
    '--data-urlencode', "presenceToken=$PresenceToken",
    '--output', 'NUL', '--write-out', '%{http_code}'
  )
  $startInfo = [Diagnostics.ProcessStartInfo]::new()
  $startInfo.FileName = $curlPath
  $startInfo.Arguments = (($arguments | ForEach-Object { ConvertTo-NativeArgument ([string]$_) }) -join ' ')
  $startInfo.UseShellExecute = $false
  $startInfo.CreateNoWindow = $true
  $startInfo.RedirectStandardOutput = $true
  $startInfo.RedirectStandardError = $true
  $process = [Diagnostics.Process]::new()
  try {
    $process.StartInfo = $startInfo
    if (-not $process.Start()) { throw 'Failed to start the token-presence check.' }
    if (-not $process.WaitForExit(7000)) {
      $process.Kill()
      $process.WaitForExit()
      throw 'The hardware token did not answer the presence check in time.'
    }
    $process.WaitForExit()
    $statusText = $process.StandardOutput.ReadToEnd().Trim()
    $errorText = $process.StandardError.ReadToEnd().Trim()
    $status = 0
    if (
      $process.ExitCode -ne 0 -or
      -not [int]::TryParse($statusText, [ref]$status) -or
      $status -ne 200
    ) {
      throw "Hardware-token presence was not confirmed (curl=$($process.ExitCode) http=$status). $errorText"
    }
  } finally {
    $process.Dispose()
  }
}

function ConvertFrom-FormBody([string]$Body) {
  $result = @{}
  foreach ($part in $Body -split '&') {
    $separator = $part.IndexOf('=')
    if ($separator -lt 0) { continue }
    $name = [Net.WebUtility]::UrlDecode($part.Substring(0, $separator))
    $value = [Net.WebUtility]::UrlDecode($part.Substring($separator + 1))
    $result[$name] = $value
  }
  return $result
}

function New-AgentCsrfToken {
  $bytes = [byte[]]::new(32)
  $random = [Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $random.GetBytes($bytes)
    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
  } finally {
    $random.Dispose()
  }
}

function ConvertTo-HtmlText([string]$Value) {
  return [Net.WebUtility]::HtmlEncode($Value)
}

function ConvertTo-NativeArgument([string]$Value) {
  if ($Value -notmatch '[\s"]') { return $Value }
  return '"' + $Value.Replace('"', '\"') + '"'
}

function Write-HttpResponse {
  param(
    [Parameter(Mandatory)]$Stream,
    [Parameter(Mandatory)][int]$StatusCode,
    [Parameter(Mandatory)][string]$Reason,
    [Parameter(Mandatory)][string]$ContentType,
    [Parameter(Mandatory)][string]$Body,
    [hashtable]$Headers = @{}
  )

  $bodyBytes = [Text.Encoding]::UTF8.GetBytes($Body)
  $responseHeaders = [ordered]@{
    'Content-Type' = $ContentType
    'Content-Length' = [string]$bodyBytes.Length
    'Cache-Control' = 'no-store, max-age=0'
    'Pragma' = 'no-cache'
    'Strict-Transport-Security' = 'max-age=31536000'
    'Content-Security-Policy' = "default-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
    'Permissions-Policy' = 'camera=(), microphone=(), geolocation=()'
    'Referrer-Policy' = 'no-referrer'
    'X-Content-Type-Options' = 'nosniff'
    'X-Frame-Options' = 'DENY'
    'Cross-Origin-Opener-Policy' = 'same-origin'
    'Cross-Origin-Resource-Policy' = 'same-origin'
    'Connection' = 'close'
  }
  foreach ($name in $Headers.Keys) {
    $responseHeaders[$name] = [string]$Headers[$name]
  }
  $lines = @("HTTP/1.1 $StatusCode $Reason")
  foreach ($name in $responseHeaders.Keys) {
    $lines += "${name}: $($responseHeaders[$name])"
  }
  $headerBytes = [Text.Encoding]::ASCII.GetBytes(($lines -join "`r`n") + "`r`n`r`n")
  $Stream.Write($headerBytes, 0, $headerBytes.Length)
  $Stream.Write($bodyBytes, 0, $bodyBytes.Length)
  $Stream.Flush()
}

function Write-AgentError($stream, [string]$message) {
  $body = '<!doctype html><html lang="en"><meta charset="utf-8"><title>Trusted workstation</title><body><h1>Device verification failed</h1><p>' + (ConvertTo-HtmlText $message) + '</p></body></html>'
  Write-HttpResponse -Stream $stream -StatusCode 502 -Reason 'Bad Gateway' `
    -ContentType 'text/html; charset=utf-8' -Body $body `
    -Headers @{ 'Content-Security-Policy' = "default-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'" }
}

function Write-AgentLoginExpired($stream) {
  $body = '<!doctype html><html lang="en"><meta charset="utf-8"><title>Sign-in request expired</title><body><h1>Sign-in request expired</h1><p>The one-time request is no longer active. This can happen if the local agent was restarted or the certificate was not selected in time.</p><p><a href="/device-auth/start">Verify the workstation and choose a certificate again</a></p></body></html>'
  Write-HttpResponse -Stream $stream -StatusCode 410 -Reason 'Gone' `
    -ContentType 'text/html; charset=utf-8' -Body $body `
    -Headers @{ 'Content-Security-Policy' = "default-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'" }
}

$pendingLogins = @{}
$activePresenceSessions = @{}
$nextPresenceSweepAt = Get-Date
$serverCertificate = Get-LocalAgentServerCertificate
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $Port)
$listener.Start()
Write-Output "Trusted-workstation agent is listening on https://localhost:$Port"

try {
  while ($true) {
    $now = Get-Date
    if ($now -ge $nextPresenceSweepAt) {
      foreach ($key in @($activePresenceSessions.Keys)) {
        $presence = $activePresenceSessions[$key]
        if ($presence.ExpiresAt -le $now) {
          $activePresenceSessions.Remove($key)
          continue
        }
        try {
          Invoke-TokenPresence -Url $presence.Url -PresenceToken $presence.Token -Thumbprint $presence.Thumbprint
          $presence.Failures = 0
        } catch {
          $presence.Failures += 1
          if ($presence.Failures -ge 3) {
            Write-Warning "Hardware-token presence was lost; the server session will be closed. $($_.Exception.Message)"
            $activePresenceSessions.Remove($key)
          }
        }
      }
      $nextPresenceSweepAt = (Get-Date).AddSeconds(2)
    }

    if (-not $listener.Pending()) {
      Start-Sleep -Milliseconds 100
      continue
    }
    $client = $listener.AcceptTcpClient()
    $stream = $null
    try {
      $client.ReceiveTimeout = 5000
      $client.SendTimeout = 5000
      $networkStream = $client.GetStream()
      $stream = [Net.Security.SslStream]::new($networkStream, $false)
      $stream.AuthenticateAsServer(
        $serverCertificate,
        $false,
        [Security.Authentication.SslProtocols]::Tls12,
        $false
      )
      $reader = [IO.StreamReader]::new(
        $stream,
        [Text.UTF8Encoding]::new($false),
        $false,
        1024,
        $true
      )
      try {
        $requestLine = $reader.ReadLine()
        $headers = @{}
        while ($true) {
          $line = $reader.ReadLine()
          if ([string]::IsNullOrEmpty($line)) { break }
          $separator = $line.IndexOf(':')
          if ($separator -gt 0) {
            $headers[$line.Substring(0, $separator).Trim().ToLowerInvariant()] = $line.Substring($separator + 1).Trim()
          }
        }
        $contentLength = 0
        if ($headers.ContainsKey('content-length')) {
          if (
            -not [int]::TryParse([string]$headers['content-length'], [ref]$contentLength) -or
            $contentLength -lt 0 -or
            $contentLength -gt 8192
          ) {
            throw 'Invalid request body length.'
          }
        }
        $requestBody = ''
        if ($contentLength -gt 0) {
          $characters = [char[]]::new($contentLength)
          $offset = 0
          while ($offset -lt $contentLength) {
            $read = $reader.Read($characters, $offset, $contentLength - $offset)
            if ($read -le 0) { throw 'Incomplete request body.' }
            $offset += $read
          }
          $requestBody = -join $characters
        }
      } finally {
        $reader.Dispose()
      }

      if ($requestLine -notmatch '^(GET|POST)\s+(\S+)\s+HTTP/1\.[01]$') {
        Write-HttpResponse -Stream $stream -StatusCode 405 -Reason 'Method Not Allowed' `
          -ContentType 'text/plain; charset=utf-8' -Body 'Method not allowed'
        continue
      }
      $method = $matches[1]
      $requestTarget = $matches[2]
      $hostHeader = [string]$headers['host']
      if ($hostHeader -notin @("127.0.0.1:$Port", "localhost:$Port")) {
        Write-HttpResponse -Stream $stream -StatusCode 400 -Reason 'Bad Request' `
          -ContentType 'text/plain; charset=utf-8' -Body 'Invalid loopback host'
        continue
      }
      $path = ([Uri]::new("https://localhost:$Port$requestTarget")).AbsolutePath
      if ($method -eq 'GET' -and $path -eq '/health') {
        Write-HttpResponse -Stream $stream -StatusCode 200 -Reason 'OK' `
          -ContentType 'application/json; charset=utf-8' -Body '{"status":"ok"}'
        continue
      }
      if (
        -not (
          ($method -eq 'GET' -and $path -eq '/device-auth/start') -or
          ($method -eq 'POST' -and $path -eq '/device-auth/complete')
        )
      ) {
        Write-HttpResponse -Stream $stream -StatusCode 404 -Reason 'Not Found' `
          -ContentType 'text/plain; charset=utf-8' -Body 'Not found'
        continue
      }

      if ($method -eq 'POST') {
        $contentType = ([string]$headers['content-type']).Split(';')[0].Trim().ToLowerInvariant()
        if ($contentType -ne 'application/x-www-form-urlencoded') {
          Write-HttpResponse -Stream $stream -StatusCode 415 -Reason 'Unsupported Media Type' `
            -ContentType 'text/plain; charset=utf-8' -Body 'Unsupported content type'
          continue
        }
      }

      try {
        foreach ($key in @($pendingLogins.Keys)) {
          if ($pendingLogins[$key].ExpiresAt -le (Get-Date)) { $pendingLogins.Remove($key) }
        }

        if ($method -eq 'GET') {
          $payload = Invoke-DeviceMtls
          $loginUri = [Uri][string]$payload.loginUrl
          $browserLoginUri = [Uri][string]$payload.browserLoginUrl
          if (
            $loginUri.Scheme -ne 'https' -or $loginUri.UserInfo -or
            $browserLoginUri.Scheme -ne 'https' -or $browserLoginUri.UserInfo -or
            $browserLoginUri.AbsolutePath -ne '/ldap/session-login'
          ) {
            throw 'The device contour returned an invalid login URL.'
          }
          $allowedSerials = @($payload.allowedUserCertificateSerials)
          if ($allowedSerials.Count -eq 0) {
            throw 'The server did not return any currently allowed user certificates.'
          }
          $grantExpiresAt = [DateTimeOffset]::Parse([string]$payload.expiresAt).LocalDateTime
          if ($grantExpiresAt -le (Get-Date)) {
            throw 'The device contour returned an already expired login request.'
          }
          $certificates = @(Get-UserCertificates -AllowedSerialNumbers $allowedSerials)
          if ($certificates.Count -eq 0) {
            throw 'No currently allowed user certificate with a private key was found in CurrentUser\My.'
          }
          $csrfToken = New-AgentCsrfToken
          $pendingLogins[$csrfToken] = [pscustomobject]@{
            LoginUrl = $loginUri.AbsoluteUri
            BrowserLoginUrl = $browserLoginUri.AbsoluteUri
            Grant = [string]$payload.grant
            AllowedThumbprints = @($certificates.Thumbprint)
            ExpiresAt = $grantExpiresAt
          }
          $certificateItems = @()
          for ($index = 0; $index -lt $certificates.Count; $index++) {
            $certificate = $certificates[$index]
            $checked = if ($index -eq 0) { ' checked' } else { '' }
            $certificateItems += '<label><input type="radio" name="thumbprint" value="' + (ConvertTo-HtmlText $certificate.Thumbprint) + '"' + $checked + '> <strong>User: ' + (ConvertTo-HtmlText $certificate.UserIdentity) + '</strong><br><small>URI SAN: urn:pam:user:' + (ConvertTo-HtmlText $certificate.UserIdentity) + ' | ' + (ConvertTo-HtmlText $certificate.Subject) + '<br>' + (ConvertTo-HtmlText $certificate.Issuer) + ' | ' + (ConvertTo-HtmlText $certificate.Thumbprint) + ' | valid until ' + (ConvertTo-HtmlText $certificate.NotAfter.ToString('yyyy-MM-dd HH:mm')) + '</small></label><br><br>'
          }
          $body = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Select user certificate</title></head><body><h1>Select a certificate or hardware token</h1><p>The workstation is verified. The local agent, not the browser, will present the selected certificate.</p><form method="post" action="/device-auth/complete"><input type="hidden" name="csrfToken" value="' + $csrfToken + '">' + ($certificateItems -join '') + '<button type="submit">Sign in with the selected certificate</button></form></body></html>'
          Write-HttpResponse -Stream $stream -StatusCode 200 -Reason 'OK' `
            -ContentType 'text/html; charset=utf-8' -Body $body `
            -Headers @{ 'Content-Security-Policy' = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'" }
          continue
        }

        # Browser Origin and Sec-Fetch-Site values can legitimately describe
        # this handoff as cross-origin (the application and local agent use
        # different ports). The unguessable, single-use token is therefore the
        # authorization boundary for this form submission.
        $form = ConvertFrom-FormBody $requestBody
        $csrfToken = [string]$form['csrfToken']
        $thumbprint = ([string]$form['thumbprint'] -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
        if ($csrfToken -notmatch '^[A-Za-z0-9_-]{43}$') {
          Write-HttpResponse -Stream $stream -StatusCode 403 -Reason 'Forbidden' `
            -ContentType 'text/plain; charset=utf-8' -Body 'Invalid sign-in request'
          continue
        }
        $pending = $pendingLogins[$csrfToken]
        if (-not $pending -or $pending.ExpiresAt -le (Get-Date)) {
          Write-AgentLoginExpired $stream
          continue
        }
        $pendingLogins.Remove($csrfToken)
        if ($thumbprint -notin @($pending.AllowedThumbprints)) {
          throw 'The selected certificate is not part of this login request.'
        }
        $session = Invoke-UserMtls -Url $pending.LoginUrl -Grant $pending.Grant -Thumbprint $thumbprint
        $presenceToken = ''
        $presenceTokenProperty = $session.PSObject.Properties['presenceToken']
        if ($null -ne $presenceTokenProperty) {
          $presenceToken = [string]$presenceTokenProperty.Value
        }
        if (-not [string]::IsNullOrWhiteSpace($presenceToken)) {
          $presenceUri = [UriBuilder]([Uri]$pending.LoginUrl)
          $presenceUri.Path = '/ldap/token-presence'
          $presenceUri.Query = ''
          $activePresenceSessions[[Guid]::NewGuid().ToString('N')] = [pscustomobject]@{
            Url = $presenceUri.Uri.AbsoluteUri
            Token = $presenceToken
            Thumbprint = $thumbprint
            ExpiresAt = [DateTimeOffset]::Parse([string]$session.expiresAt).LocalDateTime
            Failures = 0
          }
        }
        $browserLoginUri = [Uri]$pending.BrowserLoginUrl
        $nonceBytes = [byte[]]::new(18)
        $random = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $random.GetBytes($nonceBytes) } finally { $random.Dispose() }
        $nonce = [Convert]::ToBase64String($nonceBytes)
        $action = ConvertTo-HtmlText $browserLoginUri.AbsoluteUri
        $sessionToken = ConvertTo-HtmlText ([string]$session.sessionToken)
        $body = "<!doctype html><html lang=`"en`"><head><meta charset=`"utf-8`"><title>Sign-in complete</title></head><body><p>The certificate is verified. Opening the application...</p><form id=`"session-login`" method=`"post`" action=`"$action`"><input type=`"hidden`" name=`"sessionToken`" value=`"$sessionToken`"></form><script nonce=`"$nonce`">document.getElementById('session-login').submit();</script></body></html>"
        Write-HttpResponse -Stream $stream -StatusCode 200 -Reason 'OK' `
          -ContentType 'text/html; charset=utf-8' -Body $body `
          -Headers @{ 'Content-Security-Policy' = "default-src 'none'; script-src 'nonce-$nonce'; form-action $($browserLoginUri.GetLeftPart([UriPartial]::Authority)); frame-ancestors 'none'; base-uri 'none'" }
      } catch {
        Write-AgentError $stream $_.Exception.Message
      }
    } catch {
      if ($stream) {
        Write-Warning "Rejected local HTTPS connection: $($_.Exception.Message)"
      }
    } finally {
      if ($stream) { $stream.Dispose() }
      $client.Dispose()
    }
  }
} finally {
  $listener.Stop()
}
