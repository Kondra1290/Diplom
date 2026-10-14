# __PAM_SOFTWARE_CERTIFICATE_CONFIGURATION__

$ErrorActionPreference = 'Stop'
$temporaryDirectory = Join-Path $env:TEMP "pam-user-certificate-$([guid]::NewGuid().ToString('N'))"
$sessionSecret = $EnrollmentSecret
$claimed = $false
$completed = $false

function Invoke-EnrollmentApi {
  param(
    [Parameter(Mandatory=$true)][string]$Operation,
    [Parameter(Mandatory=$true)][hashtable]$Body,
    [Parameter(Mandatory=$true)][string]$Secret
  )
  $uri = "$($ApiUrl.TrimEnd('/'))/software-certificate/jobs/$RequestId/$Operation"
  try {
    return Invoke-RestMethod -Method POST -Uri $uri -Headers @{ Authorization = "Bearer $Secret"; Accept = 'application/json' } -ContentType 'application/json' -Body ($Body | ConvertTo-Json -Depth 6 -Compress)
  } catch {
    if ($_.ErrorDetails.Message) { throw "Сервер отклонил операцию: $($_.ErrorDetails.Message)" }
    throw
  }
}

function New-RsaSignature {
  param(
    [Parameter(Mandatory=$true)][Security.Cryptography.RSA]$Key,
    [Parameter(Mandatory=$true)][byte[]]$Data
  )
  return [Convert]::ToBase64String($Key.SignData($Data,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1))
}

try {
  if ($env:OS -ne 'Windows_NT') { throw 'Экспериментальная установка поддерживает только Windows.' }
  [void](New-Item -ItemType Directory -Path $temporaryDirectory)

  $serverCaPath = Join-Path $temporaryDirectory 'server-ca.cer'
  [IO.File]::WriteAllBytes($serverCaPath,[Convert]::FromBase64String($ServerCaBase64))
  Import-Certificate -FilePath $serverCaPath -CertStoreLocation Cert:\CurrentUser\Root | Out-Null

  $provider = [Security.Cryptography.CngProvider]::new('Microsoft Platform Crypto Provider')
  $deviceKey = [Security.Cryptography.CngKey]::Open("pam-device-$DeviceId",$provider,[Security.Cryptography.CngKeyOpenOptions]::MachineKey)
  try {
    $deviceRsa = [Security.Cryptography.RSACng]::new($deviceKey)
    try {
      $deviceChallengeBytes = [Convert]::FromBase64String($DeviceChallenge)
      $deviceSignature = New-RsaSignature -Key $deviceRsa -Data $deviceChallengeBytes
    } finally { $deviceRsa.Dispose() }
  } finally { $deviceKey.Dispose() }

  $claim = Invoke-EnrollmentApi -Operation 'claim' -Secret $EnrollmentSecret -Body @{ challenge = $DeviceChallenge; signature = $deviceSignature }
  $sessionSecret = [string]$claim.runSecret
  $claimed = $true

  $infPath = Join-Path $temporaryDirectory 'request.inf'
  $csrPath = Join-Path $temporaryDirectory 'request.csr'
  $certificatePath = Join-Path $temporaryDirectory 'certificate.cer'
  $chainPath = Join-Path $temporaryDirectory 'chain.cer'
  $inf = @"
[Version]
Signature="`$Windows NT`$"
[NewRequest]
Subject = "CN=$Username"
KeyLength = 2048
KeyAlgorithm = RSA
ProviderName = "Microsoft Software Key Storage Provider"
MachineKeySet = FALSE
Exportable = FALSE
KeySpec = 1
RequestType = PKCS10
HashAlgorithm = SHA256
KeyUsage = 0xa0
Silent = TRUE
[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.2
"@
  [IO.File]::WriteAllText($infPath,$inf,[Text.UTF8Encoding]::new($false))
  & certreq.exe -new -q $infPath $csrPath | Out-Null
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $csrPath)) { throw 'Не удалось создать локальный закрытый ключ и запрос на сертификат.' }

  $csrPem = [IO.File]::ReadAllText($csrPath)
  $issued = Invoke-EnrollmentApi -Operation 'csr' -Secret $sessionSecret -Body @{ csrPem = $csrPem }
  [IO.File]::WriteAllText($chainPath,[string]$issued.certificateChain,[Text.UTF8Encoding]::new($false))
  Import-Certificate -FilePath $chainPath -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
  [IO.File]::WriteAllText($certificatePath,[string]$issued.certificate,[Text.UTF8Encoding]::new($false))
  & certreq.exe -accept -user -q $certificatePath | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Windows не смог связать сертификат с созданным закрытым ключом.' }

  $serial = ([string]$issued.serialNumber -replace '[^0-9A-Fa-f]','').ToUpperInvariant()
  $installed = Get-ChildItem Cert:\CurrentUser\My | Where-Object { (($_.SerialNumber -replace '[^0-9A-Fa-f]','').ToUpperInvariant() -eq $serial) -and $_.HasPrivateKey } | Select-Object -First 1
  if (-not $installed) { throw 'Установленный сертификат с закрытым ключом не найден в хранилище текущего пользователя.' }
  $userKey = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($installed)
  try {
    $proofChallenge = [string]$issued.challenge
    $proofSignature = New-RsaSignature -Key $userKey -Data ([Convert]::FromBase64String($proofChallenge))
  } finally { $userKey.Dispose() }

  $result = Invoke-EnrollmentApi -Operation 'complete' -Secret $sessionSecret -Body @{ challenge = $proofChallenge; signature = $proofSignature }
  $completed = $true
  Write-Output "Сертификат пользователя $Username установлен. Серийный номер: $serial"
  Write-Output 'Полностью перезапустите браузер перед первым входом.'
} catch {
  $failure = $_.Exception.Message
  try { Invoke-EnrollmentApi -Operation 'abort' -Secret $sessionSecret -Body @{ message = $failure } | Out-Null } catch {}
  throw $failure
} finally {
  if (Test-Path -LiteralPath $temporaryDirectory) { Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force -ErrorAction SilentlyContinue }
  $EnrollmentSecret = $null
  $sessionSecret = $null
}
