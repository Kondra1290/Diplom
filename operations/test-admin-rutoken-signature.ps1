[CmdletBinding()]
param(
  [string]$ProviderName = 'Aktiv ruToken CSP v1.0',
  [string]$ContainerName = 'bfe130f4-898a-4155-8f02-42d43a3c4bee'
)

$ErrorActionPreference = 'Stop'
$rsa = $null
try {
  $csp = New-Object System.Security.Cryptography.CspParameters(
    1,
    $ProviderName,
    $ContainerName
  )
  $csp.KeyNumber = 1
  $csp.Flags = [System.Security.Cryptography.CspProviderFlags]::UseExistingKey
  $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider($csp)
  Write-Output 'TOKEN_CONTAINER_OPENED'
  Write-Output 'Rutoken may request its PIN for the test signature.'
  $data = [System.Text.Encoding]::UTF8.GetBytes('Lightweight PAM Rutoken proof')
  $signature = $rsa.SignData($data, 'SHA256')
  $verified = $rsa.VerifyData($data, 'SHA256', $signature)
  [pscustomobject]@{
    Provider = $rsa.CspKeyContainerInfo.ProviderName
    Container = $rsa.CspKeyContainerInfo.KeyContainerName
    SignatureBytes = $signature.Length
    Verified = $verified
  } | Format-List
  if (-not $verified) {
    throw 'The test signature could not be verified.'
  }
} finally {
  if ($null -ne $rsa) {
    $rsa.Dispose()
  }
}
