param(
  [Parameter(Mandatory=$true)][string]$Url,
  [Parameter(Mandatory=$true)][string]$Grant,
  [Parameter(Mandatory=$true)][string]$Thumbprint,
  [Parameter(Mandatory=$true)][string]$ResponsePath,
  [Parameter(Mandatory=$true)][string]$StatusPath,
  [Parameter(Mandatory=$true)][string]$ErrorPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Set-HelperState([string]$State) {
  [IO.File]::WriteAllText($ErrorPath, $State, [Text.UTF8Encoding]::new($false))
}

try {
  Set-HelperState 'Starting hardware-token helper.'
  try { [Console]::Title = 'Password Manager - unlock hardware token' } catch {}
  Write-Host 'Unlock the hardware token in its protected PIN window.'
  Write-Host 'The PIN is handled only by the token provider and is not sent to the application.'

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

  $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
  if (-not $rsa) { throw 'The selected hardware-token certificate is not RSA.' }
  Set-HelperState 'Waiting for the hardware-token PIN and private-key signature.'
  try {
    [void]$rsa.SignData(
      [Text.Encoding]::UTF8.GetBytes('pam-user-mtls-unlock'),
      [Security.Cryptography.HashAlgorithmName]::SHA256,
      [Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
  } finally {
    $rsa.Dispose()
  }
  Set-HelperState 'Hardware token unlocked. Starting mTLS authentication.'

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
      [IO.File]::WriteAllText($ResponsePath, $reader.ReadToEnd(), [Text.UTF8Encoding]::new($false))
      [IO.File]::WriteAllText($StatusPath, ([int]$response.StatusCode).ToString(), [Text.Encoding]::ASCII)
    } finally {
      $reader.Dispose()
    }
  } finally {
    $response.Dispose()
  }
} catch {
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
