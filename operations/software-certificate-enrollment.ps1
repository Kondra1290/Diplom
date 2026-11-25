# __PAM_SOFTWARE_CERTIFICATE_CONFIGURATION__

$ErrorActionPreference = 'Stop'
$certificateModule = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1'
Import-Module $certificateModule -Force
$temporaryDirectory = Join-Path $env:TEMP "pam-user-certificate-$([guid]::NewGuid().ToString('N'))"
$sessionSecret = $EnrollmentSecret
$claimed = $false
$completed = $false
$certificateInstalled = $false
$currentStage = 'INITIALIZATION'
$userKeyContainer = "pam-user-$RequestId"
$platformProviderName = 'Microsoft Platform Crypto Provider'

function Invoke-EnrollmentApi {
  param(
    [Parameter(Mandatory=$true)][string]$Operation,
    [Parameter(Mandatory=$true)][hashtable]$Body,
    [Parameter(Mandatory=$true)][string]$Secret
  )
  $uri = "$($ApiUrl.TrimEnd('/'))/software-certificate/jobs/$RequestId/$Operation"
  try {
    $json = $Body | ConvertTo-Json -Depth 6 -Compress
    $jsonBytes = [Text.Encoding]::UTF8.GetBytes($json)
    # Windows PowerShell 5.1 can try to reuse a connection after the Node.js
    # enrollment endpoint has closed it during local TPM work. A fresh TLS
    # connection for every one-time stage prevents a stale keep-alive socket
    # from turning a valid CSR submission into a connection-reset failure.
    return Invoke-RestMethod -Method POST -Uri $uri -Headers @{ Authorization = "Bearer $Secret"; Accept = 'application/json' } -ContentType 'application/json; charset=utf-8' -Body $jsonBytes -DisableKeepAlive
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

function Invoke-CapturedNativeCommand {
  param(
    [Parameter(Mandatory=$true)][string]$FilePath,
    [Parameter(Mandatory=$true)][string[]]$ArgumentList
  )
  $previousPreference = $ErrorActionPreference
  $nativeOutput = @()
  $exitCode = -1
  try {
    # Windows PowerShell can promote native stderr records to terminating
    # errors while the installer uses Stop globally. Capture the diagnostics
    # and decide from the native exit code instead.
    $ErrorActionPreference = 'Continue'
    $nativeOutput = @(& $FilePath @ArgumentList 2>&1)
    $exitCode = $LASTEXITCODE
  } finally {
    $ErrorActionPreference = $previousPreference
  }
  return [pscustomobject]@{
    ExitCode = $exitCode
    Output = (($nativeOutput | ForEach-Object { [string]$_ }) -join ' ').Trim()
  }
}

function Test-PamDeviceSan($certificate, [string]$ExpectedDeviceId) {
  $san = $certificate.Extensions |
    Where-Object { $_.Oid.Value -eq '2.5.29.17' } |
    Select-Object -First 1
  if (-not $san) { return $false }
  $expected = "urn:pam:device:$ExpectedDeviceId"
  $matches = [regex]::Matches(
    $san.Format($false),
    'urn:pam:device:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}',
    [Text.RegularExpressions.RegexOptions]::IgnoreCase
  )
  return $matches.Count -eq 1 -and
    $matches[0].Value.Equals($expected, [StringComparison]::OrdinalIgnoreCase)
}

try {
  $currentStage = 'WORKSTATION_CERTIFICATE_CHECK'
  if ($env:OS -ne 'Windows_NT') { throw 'Экспериментальная установка поддерживает только Windows.' }
  [void](New-Item -ItemType Directory -Path $temporaryDirectory)

  $serverCaPath = Join-Path $temporaryDirectory 'server-ca.cer'
  [IO.File]::WriteAllBytes($serverCaPath,[Convert]::FromBase64String($ServerCaBase64))
  Import-Certificate -FilePath $serverCaPath -CertStoreLocation Cert:\CurrentUser\Root | Out-Null

  $normalizedDeviceSerial = ($DeviceCertificateSerial -replace '[^0-9A-Fa-f]','').ToUpperInvariant()
  $deviceCertificate = Get-ChildItem Cert:\CurrentUser\My | Where-Object {
    (($_.SerialNumber -replace '[^0-9A-Fa-f]','').ToUpperInvariant() -eq $normalizedDeviceSerial) -and
    $_.HasPrivateKey -and
    $_.NotAfter -gt (Get-Date) -and
    (Test-PamDeviceSan $_ $DeviceId)
  } | Select-Object -First 1
  if (-not $deviceCertificate) {
    throw 'Сертификат доверенного рабочего места с TPM-ключом не найден в хранилище текущего пользователя.'
  }
  $deviceRsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($deviceCertificate)
  if (-not $deviceRsa) { throw 'Закрытый TPM-ключ доверенного рабочего места недоступен.' }
  try {
    $deviceChallengeBytes = [Convert]::FromBase64String($DeviceChallenge)
    $deviceSignature = New-RsaSignature -Key $deviceRsa -Data $deviceChallengeBytes
  } finally { $deviceRsa.Dispose() }

  $currentStage = 'CLAIM'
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
ProviderName = "$platformProviderName"
KeyContainer = "$userKeyContainer"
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
  $currentStage = 'TPM_KEY_AND_CSR_CREATION'
  $csrRequest = Invoke-CapturedNativeCommand -FilePath 'certreq.exe' -ArgumentList @('-user','-new','-q',$infPath,$csrPath)
  if ($csrRequest.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $csrPath)) {
    $details = if ([string]::IsNullOrWhiteSpace($csrRequest.Output)) { 'certreq.exe не вернул диагностических данных.' } else { $csrRequest.Output }
    throw "Не удалось создать неэкспортируемый ключ через Microsoft Platform Crypto Provider. Проверьте наличие и готовность TPM 2.0. certreq: $details"
  }

  $platformProvider = [Security.Cryptography.CngProvider]::new($platformProviderName)
  $createdKey = [Security.Cryptography.CngKey]::Open($userKeyContainer, $platformProvider)
  try {
    $forbiddenExportPolicies =
      [Security.Cryptography.CngExportPolicies]::AllowExport -bor
      [Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    if (($createdKey.ExportPolicy -band $forbiddenExportPolicies) -ne 0) {
      throw 'TPM-ключ пользователя допускает экспорт и не может использоваться.'
    }
    if ($createdKey.Provider.Provider -ne $platformProviderName) {
      throw 'Ключ пользователя создан не в Microsoft Platform Crypto Provider.'
    }
  } finally {
    $createdKey.Dispose()
  }

  $csrPem = [IO.File]::ReadAllText($csrPath)
  $currentStage = 'CSR_SUBMISSION'
  $issued = Invoke-EnrollmentApi -Operation 'csr' -Secret $sessionSecret -Body @{
    csrPem = $csrPem
    keyProtection = @{
      format = 'PAM_TPM_DECLARATION_V1'
      platform = 'WINDOWS'
      provider = $platformProviderName
      hardwareBacked = $true
      exportable = $false
      keyReference = $userKeyContainer
    }
  }
  [IO.File]::WriteAllText($chainPath,[string]$issued.certificateChain,[Text.UTF8Encoding]::new($false))
  Import-Certificate -FilePath $chainPath -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
  [IO.File]::WriteAllText($certificatePath,[string]$issued.certificate,[Text.UTF8Encoding]::new($false))
  $currentStage = 'CERTIFICATE_INSTALLATION'
  $serial = ([string]$issued.serialNumber -replace '[^0-9A-Fa-f]','').ToUpperInvariant()
  $acceptRequest = Invoke-CapturedNativeCommand -FilePath 'certreq.exe' -ArgumentList @('-user','-accept','-q',$certificatePath)
  $installed = Get-ChildItem Cert:\CurrentUser\My | Where-Object { (($_.SerialNumber -replace '[^0-9A-Fa-f]','').ToUpperInvariant() -eq $serial) -and $_.HasPrivateKey } | Select-Object -First 1
  if (-not $installed) {
    # certreq occasionally installs the issued certificate without persisting
    # the link to an explicitly named CNG/TPM container. Import it into the
    # same user store and ask Windows to repair that association by public key.
    $importedCertificate = Import-Certificate -FilePath $certificatePath -CertStoreLocation Cert:\CurrentUser\My
    $repairRequest = Invoke-CapturedNativeCommand -FilePath 'certutil.exe' -ArgumentList @('-user','-f','-repairstore','My',$importedCertificate.Thumbprint)
    $installed = Get-ChildItem Cert:\CurrentUser\My | Where-Object { (($_.SerialNumber -replace '[^0-9A-Fa-f]','').ToUpperInvariant() -eq $serial) -and $_.HasPrivateKey } | Select-Object -First 1
    if (-not $installed) {
      $acceptDetails = if ([string]::IsNullOrWhiteSpace($acceptRequest.Output)) { "код $($acceptRequest.ExitCode), без диагностических данных" } else { "код $($acceptRequest.ExitCode): $($acceptRequest.Output)" }
      $repairDetails = if ([string]::IsNullOrWhiteSpace($repairRequest.Output)) { "код $($repairRequest.ExitCode), без диагностических данных" } else { "код $($repairRequest.ExitCode): $($repairRequest.Output)" }
      throw "Windows не смог связать сертификат с созданным закрытым ключом. certreq: $acceptDetails; certutil: $repairDetails"
    }
  }
  $certificateInstalled = $true
  $userKey = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($installed)
  try {
    if ($userKey -isnot [Security.Cryptography.RSACng] -or $userKey.Key.Provider.Provider -ne $platformProviderName) {
      throw 'Установленный сертификат не связан с ожидаемым TPM-ключом.'
    }
    $proofChallenge = [string]$issued.challenge
    $proofSignature = New-RsaSignature -Key $userKey -Data ([Convert]::FromBase64String($proofChallenge))
  } finally { $userKey.Dispose() }

  $currentStage = 'PROOF_COMPLETION'
  $result = Invoke-EnrollmentApi -Operation 'complete' -Secret $sessionSecret -Body @{ challenge = $proofChallenge; signature = $proofSignature }
  $completed = $true
  Write-Output "Сертификат пользователя $Username установлен. Серийный номер: $serial"
  Write-Output 'Полностью перезапустите браузер перед первым входом.'
} catch {
  $failure = $_.Exception.Message
  try {
    $diagnosticDirectory = [Environment]::GetFolderPath('Desktop')
    if ([string]::IsNullOrWhiteSpace($diagnosticDirectory)) {
      $diagnosticDirectory = $env:TEMP
    }
    $diagnosticPath = Join-Path $diagnosticDirectory "Ошибка-установки-сертификата-$Username.txt"
    $diagnosticText = @(
      "Время: $([DateTimeOffset]::Now.ToString('o'))"
      "Заявка: $RequestId"
      "Пользователь: $Username"
      "Рабочее место: $DeviceId"
      "Этап: $currentStage"
      "Ошибка: $failure"
    ) -join [Environment]::NewLine
    [IO.File]::WriteAllText($diagnosticPath,$diagnosticText,[Text.UTF8Encoding]::new($true))
    Write-Output "Диагностический файл: $diagnosticPath"
  } catch {}
  try { Invoke-EnrollmentApi -Operation 'abort' -Secret $sessionSecret -Body @{ message = $failure } | Out-Null } catch {}
  throw $failure
} finally {
  if (Test-Path -LiteralPath $temporaryDirectory) { Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force -ErrorAction SilentlyContinue }
  if (-not $certificateInstalled) {
    try {
      $provider = [Security.Cryptography.CngProvider]::new($platformProviderName)
      $orphanedKey = [Security.Cryptography.CngKey]::Open($userKeyContainer, $provider)
      try { $orphanedKey.Delete() } finally { $orphanedKey.Dispose() }
    } catch [Security.Cryptography.CryptographicException] {}
  }
  $EnrollmentSecret = $null
  $sessionSecret = $null
}
