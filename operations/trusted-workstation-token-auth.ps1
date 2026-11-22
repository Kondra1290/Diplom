param(
  [Parameter(Mandatory=$true)][string]$Url,
  [Parameter(Mandatory=$true)][string]$Grant,
  [Parameter(Mandatory=$true)][string]$Thumbprint,
  [Parameter(Mandatory=$true)][string]$PresenceUrl,
  [Parameter(Mandatory=$true)][string]$ResponsePath,
  [Parameter(Mandatory=$true)][string]$StatusPath,
  [Parameter(Mandatory=$true)][string]$ErrorPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$helperLogDirectory = Join-Path $env:LOCALAPPDATA 'LightweightPAM\logs'
New-Item -ItemType Directory -Path $helperLogDirectory -Force | Out-Null
$helperLogPath = Join-Path $helperLogDirectory 'hardware-token-presence.log'

function Write-HelperLog([string]$Message) {
  $line = "{0:o} {1}" -f [DateTimeOffset]::Now, $Message
  Add-Content -LiteralPath $helperLogPath -Value $line -Encoding UTF8
}

function Set-HelperState([string]$State) {
  [IO.File]::WriteAllText($ErrorPath, $State, [Text.UTF8Encoding]::new($false))
  Write-HelperLog $State
}

function Invoke-TokenPresenceHeartbeat {
  param(
    [Parameter(Mandatory)][string]$PresenceUrl,
    [Parameter(Mandatory)][string]$PresenceToken
  )

  $requestBody = [Text.Encoding]::UTF8.GetBytes(
    'presenceToken=' + [Uri]::EscapeDataString($PresenceToken)
  )
  $request = [Net.HttpWebRequest]::Create($PresenceUrl)
  $request.Method = 'POST'
  $request.Accept = 'application/json'
  $request.ContentType = 'application/x-www-form-urlencoded'
  $request.ContentLength = $requestBody.Length
  $request.KeepAlive = $false
  $request.Timeout = 7000
  $request.ReadWriteTimeout = 7000

  $requestStream = $request.GetRequestStream()
  try {
    $requestStream.Write($requestBody, 0, $requestBody.Length)
  } finally {
    $requestStream.Dispose()
  }

  $response = $request.GetResponse()
  try {
    $statusCode = [int]$response.StatusCode
    if ($statusCode -lt 200 -or $statusCode -ge 300) {
      throw "Hardware-token presence was rejected (HTTP $([int]$response.StatusCode))."
    }
    $reader = [IO.StreamReader]::new($response.GetResponseStream(), [Text.Encoding]::UTF8)
    try {
      $payload = $reader.ReadToEnd() | ConvertFrom-Json
    } finally {
      $reader.Dispose()
    }
    if ([string]$payload.presenceToken -notmatch '^[A-Za-z0-9_-]{43}$') {
      throw 'The server returned an invalid next presence token.'
    }
    return $payload
  } finally {
    $response.Dispose()
  }
}

function Get-PresentRutokenDeviceIds {
  return @(
    Get-PnpDevice -PresentOnly -ErrorAction Stop |
      Where-Object { $_.InstanceId -match '(?i)^USB\\VID_0A89' } |
      ForEach-Object { ([string]$_.InstanceId).ToUpperInvariant() } |
      Sort-Object -Unique
  )
}

try {
  Set-HelperState 'Starting hardware-token helper.'
  try { [Console]::Title = 'Password Manager - unlock hardware token' } catch {}
  Write-Host 'Unlock the hardware token in its protected PIN window.'
  Write-Host 'The PIN is handled only by the token provider and is not sent to the application.'

  $presenceUri = [Uri]$PresenceUrl
  if (
    $presenceUri.Scheme -ne 'https' -or
    $presenceUri.UserInfo -or
    $presenceUri.AbsolutePath -ne '/ldap/token-presence'
  ) {
    throw 'PresenceUrl must be an HTTPS /ldap/token-presence URL without user information.'
  }

  $normalizedThumbprint = ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
  $store = [Security.Cryptography.X509Certificates.X509Store]::new(
    [Security.Cryptography.X509Certificates.StoreName]::My,
    [Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
  )
  try {
    $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
    $certificate = @(
      $store.Certificates | Where-Object {
        (($_.Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()) -eq $normalizedThumbprint
      }
    ) | Select-Object -First 1
  } finally {
    $store.Close()
    $store.Dispose()
  }
  if (-not $certificate) {
    throw 'The selected certificate is no longer present in CurrentUser\My.'
  }
  if (-not $certificate.HasPrivateKey) {
    throw 'The selected certificate has no accessible private key.'
  }

  $tokenDeviceIds = @(Get-PresentRutokenDeviceIds)
  if ($tokenDeviceIds.Count -eq 0) {
    throw 'A connected Rutoken USB device (VID_0A89) was not found.'
  }
  Set-HelperState 'Waiting for the hardware-token PIN during mTLS authentication.'

  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  # The private project CA does not publish an online CRL. Keep normal chain,
  # validity and hostname verification, but match curl --ssl-revoke-best-effort
  # by not failing solely because revocation infrastructure is unavailable.
  [Net.ServicePointManager]::CheckCertificateRevocationList = $false
  $requestBody = [Text.Encoding]::UTF8.GetBytes(
    'grant=' + [Uri]::EscapeDataString($Grant)
  )
  $request = [Net.HttpWebRequest]::Create($Url)
  $request.Method = 'POST'
  $request.Accept = 'application/json'
  $request.ContentType = 'application/x-www-form-urlencoded'
  $request.ContentLength = $requestBody.Length
  $request.ClientCertificates.Add($certificate) | Out-Null
  $request.Timeout = 45000
  $request.ReadWriteTimeout = 45000

  $requestStream = $request.GetRequestStream()
  try {
    $requestStream.Write($requestBody, 0, $requestBody.Length)
  } finally {
    $requestStream.Dispose()
  }

  Set-HelperState 'Hardware token unlocked. Waiting for the mTLS server response.'
  $response = $request.GetResponse()
  try {
    $reader = [IO.StreamReader]::new($response.GetResponseStream(), [Text.Encoding]::UTF8)
    try {
      $responseBody = $reader.ReadToEnd()
      [IO.File]::WriteAllText($ResponsePath, $responseBody, [Text.UTF8Encoding]::new($false))
      [IO.File]::WriteAllText($StatusPath, ([int]$response.StatusCode).ToString(), [Text.Encoding]::ASCII)
    } finally {
      $reader.Dispose()
    }
  } finally {
    $response.Dispose()
  }

  # The original mTLS exchange has already proved possession of the token key.
  # Subsequent heartbeats rotate an unguessable server marker while this local
  # trusted-workstation process verifies that the same USB device stays present.
  # Re-signing every heartbeat would make CSPs without PIN caching prompt every
  # two seconds.
  $session = $responseBody | ConvertFrom-Json
  $presenceTokenProperty = $session.PSObject.Properties['presenceToken']
  if ($null -ne $presenceTokenProperty -and -not [string]::IsNullOrWhiteSpace([string]$presenceTokenProperty.Value)) {
    $expiresAt = [DateTimeOffset]::Parse([string]$session.expiresAt)
    $currentPresenceToken = [string]$presenceTokenProperty.Value
    $consecutiveFailures = 0
    $consecutiveAbsenceChecks = 0
    Set-HelperState 'Hardware token unlocked. Presence monitoring is active.'
    try { [Console]::Title = 'Password Manager - hardware token active' } catch {}
    Write-Host 'Authentication completed. Keep the hardware token inserted while the session is active.'

    while ([DateTimeOffset]::UtcNow -lt $expiresAt) {
      Start-Sleep -Seconds 2
      try {
        $presentDeviceIds = @(Get-PresentRutokenDeviceIds)
        $missingDeviceIds = @(
          $tokenDeviceIds | Where-Object { $_ -notin $presentDeviceIds }
        )
        if ($missingDeviceIds.Count -gt 0) {
          $consecutiveAbsenceChecks++
          Write-HelperLog "Rutoken PnP check $consecutiveAbsenceChecks/3 did not find all initial device interfaces."
          if ($consecutiveAbsenceChecks -ge 3) {
            Write-Warning 'The Rutoken USB device was removed. The server session will be closed.'
            Write-HelperLog 'Rutoken presence was lost after three consecutive PnP checks.'
            break
          }
          continue
        }
        $consecutiveAbsenceChecks = 0
        $confirmation = Invoke-TokenPresenceHeartbeat `
          -PresenceUrl $presenceUri.AbsoluteUri `
          -PresenceToken $currentPresenceToken
        $currentPresenceToken = [string]$confirmation.presenceToken
        $consecutiveFailures = 0
      } catch {
        $consecutiveFailures++
        Write-HelperLog "Presence heartbeat failure $consecutiveFailures/3: $($_.Exception.Message)"
        if ($consecutiveFailures -ge 3) {
          Write-Warning "Hardware-token presence was lost. The server session will be closed. $($_.Exception.Message)"
          break
        }
      }
    }
  }
} catch {
  Write-HelperLog "Hardware-token helper failed: $($_.Exception.Message)"
  $statusCode = 0
  $responseBody = ''
  if ($_.Exception -is [Net.WebException] -and $_.Exception.Response) {
    $webResponse = $_.Exception.Response
    try {
      $statusCode = [int]$webResponse.StatusCode
      $reader = [IO.StreamReader]::new($webResponse.GetResponseStream(), [Text.Encoding]::UTF8)
      try { $responseBody = $reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally {
      $webResponse.Dispose()
    }
  }
  [IO.File]::WriteAllText($ResponsePath, $responseBody, [Text.UTF8Encoding]::new($false))
  [IO.File]::WriteAllText($StatusPath, $statusCode.ToString(), [Text.Encoding]::ASCII)
  [IO.File]::WriteAllText($ErrorPath, $_.Exception.Message, [Text.UTF8Encoding]::new($false))
  exit 1
}
