[CmdletBinding()]
param(
  [string]$ApiUrl = 'https://localhost:3443',
  [ValidatePattern('^[0-9a-fA-F-]{36}$')]
  [string]$RequestId,
  [string]$ProviderName = 'Aktiv ruToken CSP v1.0',
  [ValidatePattern('^[A-Za-z0-9._:-]{3,128}$')]
  [string]$DeviceSerial,
  [ValidatePattern('^[A-Za-z0-9_-]{43}$')]
  [string]$EnrollmentSecret
)

$DownloadedEnrollmentScript = $false
# __PAM_DOWNLOADED_CONFIGURATION__

if ([string]::IsNullOrWhiteSpace($RequestId)) {
  throw 'Не указан идентификатор заявки регистрации аппаратного токена.'
}
if ([string]::IsNullOrWhiteSpace($DeviceSerial)) {
  throw 'Не указан серийный номер аппаратного токена.'
}

$minimumPowerShellMajorVersion = 7
if ($PSVersionTable.PSVersion.Major -lt $minimumPowerShellMajorVersion) {
  $modernPowerShellCommand = Get-Command pwsh.exe -ErrorAction SilentlyContinue
  $modernPowerShellCandidates = @(
    if ($null -ne $modernPowerShellCommand) {
      $modernPowerShellCommand.Source
    }
    if (-not [string]::IsNullOrWhiteSpace($env:ProgramFiles)) {
      Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
      Join-Path $env:USERPROFILE '.cache\codex-runtimes\codex-primary-runtime\dependencies\native\powershell\pwsh.exe'
    }
  ) | Where-Object {
    -not [string]::IsNullOrWhiteSpace([string]$_) -and
    (Test-Path -LiteralPath $_ -PathType Leaf)
  } | Select-Object -Unique
  $modernPowerShellPath = $modernPowerShellCandidates | Select-Object -First 1
  if ([string]::IsNullOrWhiteSpace([string]$modernPowerShellPath)) {
    throw 'Для службы регистрации аппаратных токенов требуется PowerShell 7 или новее. Установите PowerShell 7 и повторите команду; Windows PowerShell 5.1 не может безопасно создать запрос PKCS#10 с существующим ключом Рутокен CSP.'
  }

  $relayArguments = @(
    '-NoLogo',
    '-NoProfile',
    '-ExecutionPolicy', 'Bypass',
    '-File', $PSCommandPath,
    '-ApiUrl', $ApiUrl,
    '-RequestId', $RequestId,
    '-ProviderName', $ProviderName,
    '-DeviceSerial', $DeviceSerial
  )
  Write-Output "Служба регистрации аппаратных токенов продолжает работу в PowerShell 7: $modernPowerShellPath"
  & $modernPowerShellPath @relayArguments
  if ($LASTEXITCODE -ne 0) {
    throw "Служба регистрации аппаратных токенов в PowerShell 7 завершилась с кодом $LASTEXITCODE."
  }
  return
}

$ErrorActionPreference = 'Stop'
$temporaryDirectory = Join-Path $env:TEMP "pam-token-enrollment-$([guid]::NewGuid())"
New-Item -ItemType Directory -Path $temporaryDirectory -Force | Out-Null
$hardwareKey = $null
$containerName = $null
$installedThumbprint = $null
$registrationCompleted = $false
$adapterManufacturer = 'Aktiv'
$adapterModel = 'Rutoken Lite'

function Invoke-EnrollmentAgentApi {
  param(
    [Parameter(Mandatory=$true)][ValidateSet('GET','POST')][string]$Method,
    [Parameter(Mandatory=$true)][string]$Path,
    [object]$Body
  )
  $parameters = @{
    Method = $Method
    Uri = "$($ApiUrl.TrimEnd('/'))$Path"
    Headers = @{
      Accept = 'application/json'
      Authorization = "Bearer $script:enrollmentSecret"
    }
  }
  if ($null -ne $Body) {
    $parameters.ContentType = 'application/json'
    $parameters.Body = $Body | ConvertTo-Json -Depth 8 -Compress
  }
  try {
    return Invoke-RestMethod @parameters
  } catch {
    $statusCode = if ($null -ne $_.Exception.Response) {
      [int]$_.Exception.Response.StatusCode
    } else {
      0
    }
    if ($statusCode -eq 401) {
      throw 'Одноразовый билет службы регистрации аппаратных токенов недействителен, истёк, уже использован или заблокирован после неудачных попыток.'
    }
    throw
  }
}

function Get-RutokenContainerNames {
  $containerOutput = (& certutil.exe -user -key -csp $ProviderName 2>&1 | Out-String)
  if ($LASTEXITCODE -ne 0) {
    throw "Could not enumerate key containers for '$ProviderName': $($containerOutput.Trim())"
  }
  return @(
    [regex]::Matches(
      $containerOutput,
      '(?m)^\s{2}(?<name>[^\r\n\[]+?)(?:\s+\[[^\r\n]*\])?\r?\n\s{2}RSA\s*$'
    ) | ForEach-Object { $_.Groups['name'].Value.Trim() }
  )
}

function Get-PamCertificateIdentity {
  param(
    [Parameter(Mandatory=$true)]
    [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
  )

  $subjectAlternativeName = $Certificate.Extensions |
    Where-Object { $_.Oid.Value -eq '2.5.29.17' } |
    Select-Object -First 1
  if ($null -ne $subjectAlternativeName) {
    $formatted = $subjectAlternativeName.Format($false)
    $match = [regex]::Match($formatted, 'urn:pam:user:(?<username>[A-Za-z0-9._-]+)')
    if ($match.Success) {
      return $match.Groups['username'].Value.ToLowerInvariant()
    }
  }

  return $Certificate.GetNameInfo(
    [Security.Cryptography.X509Certificates.X509NameType]::SimpleName,
    $false
  ).Trim().ToLowerInvariant()
}

function Get-ProjectSoftwareCertificates {
  param(
    [Parameter(Mandatory=$true)][string]$StoreName,
    [Parameter(Mandatory=$true)][string]$Username
  )

  $store = [Security.Cryptography.X509Certificates.X509Store]::new($StoreName, 'CurrentUser')
  try {
    $store.Open(
      [Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor
      [Security.Cryptography.X509Certificates.OpenFlags]::IncludeArchived
    )
    return @(
      $store.Certificates |
        Where-Object {
          $_.Issuer -eq 'CN=Password Manager Development CA' -and
          $_.HasPrivateKey -and
          $_.NotAfter -gt (Get-Date) -and
          (Get-PamCertificateIdentity -Certificate $_) -eq $Username.Trim().ToLowerInvariant()
        }
    )
  } finally {
    $store.Close()
  }
}

function Move-CertificateToArchiveBySerial {
  param(
    [Parameter(Mandatory=$true)][string]$CertificateSerial
  )

  $normalizedSerial = ($CertificateSerial -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
  $candidates = @(
    Get-ChildItem Cert:\CurrentUser\My |
      Where-Object {
        ($_.SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -eq
          $normalizedSerial
      }
  )
  if ($candidates.Count -eq 0) { return }

  $personalStore = [Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
  $archiveStore = [Security.Cryptography.X509Certificates.X509Store]::new('Disallowed', 'CurrentUser')
  try {
    $personalStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    $archiveStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    foreach ($candidate in $candidates) {
      $archiveStore.Add($candidate)
      $personalStore.Remove($candidate)
      Write-Output "Archived certificate: $($candidate.SerialNumber)"
    }
  } finally {
    $archiveStore.Close()
    $personalStore.Close()
  }
}

function Restore-SourceSoftwareCertificate {
  param(
    [Parameter(Mandatory=$true)][string]$Username,
    [Parameter(Mandatory=$true)][string]$HardwareCertificateSerial
  )

  $normalizedHardwareSerial = ($HardwareCertificateSerial -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
  $personalCandidates = @(
    Get-ProjectSoftwareCertificates -StoreName 'My' -Username $Username |
      Where-Object {
        ($_.SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -ne
          $normalizedHardwareSerial
      }
  )
  if ($personalCandidates.Count -gt 0) {
    $selected = $personalCandidates |
      Sort-Object -Property @(
        @{ Expression = { $_.FriendlyName -match 'software' }; Descending = $true },
        @{ Expression = { $_.NotAfter }; Descending = $true }
      ) |
      Select-Object -First 1
    Write-Output "Demonstration certificate is ready for previous token owner ${Username}: $($selected.SerialNumber)"
    return
  }

  $archivedCandidates = @(
    Get-ProjectSoftwareCertificates -StoreName 'Disallowed' -Username $Username |
      Where-Object {
        ($_.SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -ne
          $normalizedHardwareSerial
      }
  )
  $certificate = $archivedCandidates |
    Sort-Object -Property @(
      @{ Expression = { $_.FriendlyName -match 'software' }; Descending = $true },
      @{ Expression = { $_.NotAfter }; Descending = $true }
    ) |
    Select-Object -First 1
  if ($null -eq $certificate) {
    throw "No valid project demonstration certificate is available for previous token owner '$Username'."
  }

  $personalStore = [Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
  $archiveStore = [Security.Cryptography.X509Certificates.X509Store]::new('Disallowed', 'CurrentUser')
  try {
    $personalStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    $archiveStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    $personalStore.Add($certificate)
    $archiveStore.Remove($certificate)
  } finally {
    $archiveStore.Close()
    $personalStore.Close()
  }
  Write-Output "Restored demonstration certificate for previous token owner ${Username}: $($certificate.SerialNumber)"
}

function Assert-SourceSoftwareCertificateAvailable {
  param(
    [Parameter(Mandatory=$true)][string]$Username,
    [Parameter(Mandatory=$true)][string]$HardwareCertificateSerial
  )

  $normalizedHardwareSerial = ($HardwareCertificateSerial -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
  $available = @(
    @(
      Get-ProjectSoftwareCertificates -StoreName 'My' -Username $Username
      Get-ProjectSoftwareCertificates -StoreName 'Disallowed' -Username $Username
    ) | Where-Object {
      ($_.SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -ne
        $normalizedHardwareSerial
    }
  )
  if ($available.Count -eq 0) {
    $certificatePreparationScript = Join-Path $PSScriptRoot 'ensure-test-admin-software-certificate.ps1'
    if (-not (Test-Path -LiteralPath $certificatePreparationScript -PathType Leaf)) {
      throw "Test rebinding cannot prepare a fallback demonstration certificate for the current token owner '$Username': $certificatePreparationScript was not found."
    }

    Write-Output "Preparing a fallback demonstration certificate for previous token owner ${Username}."
    $preparationOutput = @(
      & $certificatePreparationScript -AdminUsername $Username
    )
    $preparedSerial = [string]($preparationOutput | Select-Object -Last 1)
    $normalizedPreparedSerial = ($preparedSerial -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ([string]::IsNullOrWhiteSpace($normalizedPreparedSerial)) {
      throw "Test rebinding could not prepare a fallback demonstration certificate for the current token owner '$Username'."
    }

    # Keep the fallback out of the active personal store while the hardware
    # binding is still valid. It is restored only after a successful transfer.
    Move-CertificateToArchiveBySerial -CertificateSerial $normalizedPreparedSerial

    $available = @(
      @(
        Get-ProjectSoftwareCertificates -StoreName 'My' -Username $Username
        Get-ProjectSoftwareCertificates -StoreName 'Disallowed' -Username $Username
      ) | Where-Object {
        ($_.SerialNumber -replace '[^0-9A-Fa-f]', '').ToUpperInvariant() -ne
          $normalizedHardwareSerial
      }
    )
  }

  if ($available.Count -eq 0) {
    throw "Test rebinding cannot start because no valid project demonstration certificate is available for the current token owner '$Username'."
  }
}

try {
  if ([string]::IsNullOrWhiteSpace($EnrollmentSecret)) {
    $secureTicket = Read-Host 'Одноразовый билет службы регистрации аппаратных токенов' -AsSecureString
    $ticketPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureTicket)
    try {
      $script:enrollmentSecret = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ticketPointer)
    } finally {
      [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ticketPointer)
    }
  } else {
    $script:enrollmentSecret = $EnrollmentSecret
  }
  if ($script:enrollmentSecret -notmatch '^[A-Za-z0-9_-]{43}$') {
    throw 'Одноразовый билет службы регистрации аппаратных токенов имеет неверный формат.'
  }
  $claimedRun = Invoke-EnrollmentAgentApi `
    -Method POST `
    -Path "/enrollment-agent/jobs/$RequestId/claim" `
    -Body @{}
  $script:enrollmentSecret = [string]$claimedRun.executionSecret
  if ($script:enrollmentSecret -notmatch '^[A-Za-z0-9_-]{43}$') {
    throw 'Сервер не вернул временный ключ выполнения регистрации.'
  }
  $job = $claimedRun.enrollment
  $providerList = (& certutil.exe -csplist 2>&1 | Out-String)
  # certutil can return NTE_DEVICE_NOT_READY for an unrelated Windows provider
  # while still listing the requested third-party CSP correctly.
  if ($providerList -notmatch [regex]::Escape($ProviderName)) {
    throw "Cryptographic provider '$ProviderName' is not installed."
  }
  Write-Output "Enrollment job: $($job.id)"
  Write-Output "Target user: $($job.username)"
  if (
    -not [string]::IsNullOrWhiteSpace([string]$job.testRebindSourceCertificateSerial) -and
    ([string]$job.testRebindSourceOwner) -ne ([string]$job.username)
  ) {
    Assert-SourceSoftwareCertificateAvailable `
      -Username ([string]$job.testRebindSourceOwner) `
      -HardwareCertificateSerial ([string]$job.testRebindSourceCertificateSerial)
    Write-Output "Demonstration certificate for previous token owner $($job.testRebindSourceOwner) is available."
  }
  Write-Output 'Rutoken will request its PIN while creating a new non-exportable key container.'
  $rutokenControlCenter = @(Get-Process -Name 'rtcontrolcenter' -ErrorAction SilentlyContinue)
  $visibleRutokenControlCenter = @(
    $rutokenControlCenter |
      Where-Object { $_.MainWindowHandle -ne 0 }
  )
  if ($visibleRutokenControlCenter.Count -gt 0) {
    throw 'Close Rutoken Control Center before enrollment. It can hold the token and prevent the CSP from creating a key container.'
  }
  if ($rutokenControlCenter.Count -gt 0) {
    Write-Warning 'Фоновый процесс панели управления Рутокен обнаружен, но открытого окна нет. Регистрация продолжится; если CSP не сможет создать контейнер, завершите rtcontrolcenter.exe через область уведомлений или диспетчер задач и повторите операцию.'
  }
  $certificatePath = Join-Path $temporaryDirectory 'token-cert.pem'
  $chainDirectory = Join-Path $temporaryDirectory 'chain'
  New-Item -ItemType Directory -Path $chainDirectory -Force | Out-Null
  $requestConfigurationPath = Join-Path $temporaryDirectory 'token-request.inf'
  $requestPath = Join-Path $temporaryDirectory 'token-request.req'
  $containersBefore = @(Get-RutokenContainerNames)

  # Hardware CSPs do not all implement the implicit create-or-open behaviour
  # of RSACryptoServiceProvider consistently. In particular, Rutoken CSP can
  # interpret a new named container as an existing one and ask for another
  # device. certreq explicitly requests creation of a new key set and is the
  # supported Windows enrollment path for this provider.
  $escapedSubject = "CN=$($job.username)".Replace('"', '\"')
  $escapedProvider = $ProviderName.Replace('"', '\"')
  $requestConfiguration = @"
[Version]
Signature="`$Windows NT`$"

[NewRequest]
Subject="$escapedSubject"
KeyAlgorithm=RSA
KeyLength=2048
HashAlgorithm=sha256
ProviderName="$escapedProvider"
ProviderType=1
KeySpec=1
KeyUsage=0xa0
MachineKeySet=FALSE
Exportable=FALSE
UseExistingKeySet=FALSE
RequestType=PKCS10
SMIME=FALSE
FriendlyName="$($job.username) PAM hardware token"

[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.2
"@
  [IO.File]::WriteAllText(
    $requestConfigurationPath,
    $requestConfiguration,
    [Text.UTF8Encoding]::new($false)
  )
  Write-Output 'Creating a new key container on the connected Rutoken.'
  $certreqOutput = (& certreq.exe -user -new $requestConfigurationPath $requestPath 2>&1 | Out-String)
  $certreqExitCode = $LASTEXITCODE
  $containersAfter = @(Get-RutokenContainerNames)
  $newContainers = @(
    $containersAfter | Where-Object { $_ -notin $containersBefore }
  )
  if ($newContainers.Count -ne 1) {
    if ($certreqExitCode -ne 0) {
      $backgroundControlCenter = @(
        Get-Process -Name 'rtcontrolcenter' -ErrorAction SilentlyContinue
      )
      if ($backgroundControlCenter.Count -gt 0) {
        throw "Rutoken CSP did not create a key container. A background rtcontrolcenter.exe process is still running; close it through the notification area or Task Manager and retry. certreq output: $($certreqOutput.Trim())"
      }
      throw "Rutoken CSP did not create exactly one key container. certreq output: $($certreqOutput.Trim())"
    }
    throw "Служба регистрации аппаратных токенов ожидала один новый контейнер Рутокен, но обнаружила: $($newContainers.Count). Закройте другие криптографические средства и повторите попытку."
  }
  $containerName = $newContainers[0]
  Write-Output "Created Rutoken key container: $containerName"

  $cspParameters = [Security.Cryptography.CspParameters]::new(
    1,
    $ProviderName,
    $containerName
  )
  $cspParameters.KeyNumber = [int][Security.Cryptography.KeyNumber]::Exchange
  $cspParameters.Flags = [Security.Cryptography.CspProviderFlags]::UseExistingKey
  $hardwareKey = [Security.Cryptography.RSACryptoServiceProvider]::new($cspParameters)
  $hardwareKey.PersistKeyInCsp = $true
  if (
    $hardwareKey.CspKeyContainerInfo.ProviderName -ne $ProviderName -or
    $hardwareKey.CspKeyContainerInfo.KeyContainerName -ne $containerName -or
    -not (
      $hardwareKey.CspKeyContainerInfo.HardwareDevice -or
      $hardwareKey.CspKeyContainerInfo.Removable
    )
  ) {
    throw 'The generated key is not backed by the selected Rutoken CSP.'
  }

  if ($certreqExitCode -eq 0 -and (Test-Path -LiteralPath $requestPath)) {
    $requestText = [IO.File]::ReadAllText($requestPath).Trim()
    if ($requestText -match '^-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----') {
      $csrPem = $requestText
    } elseif ($requestText -match '^[A-Za-z0-9+/=\r\n]+$') {
      $csrBody = ($requestText -replace '\s', '')
      $csrPem = "-----BEGIN CERTIFICATE REQUEST-----`r`n$csrBody`r`n-----END CERTIFICATE REQUEST-----`r`n"
    } else {
      $csrBody = [Convert]::ToBase64String(
        [IO.File]::ReadAllBytes($requestPath),
        [Base64FormattingOptions]::InsertLineBreaks
      )
      $csrPem = "-----BEGIN CERTIFICATE REQUEST-----`r`n$csrBody`r`n-----END CERTIFICATE REQUEST-----`r`n"
    }
  } else {
    Write-Output 'Рутокен CSP создал ключ, но не создал запрос; служба регистрации аппаратных токенов завершает формирование запроса с существующим ключом.'
    $certificateRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
      "CN=$($job.username)",
      $hardwareKey,
      [Security.Cryptography.HashAlgorithmName]::SHA256,
      [Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
    $certificateRequest.CertificateExtensions.Add(
      [Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
        [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature -bor
          [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyEncipherment,
        $true
      )
    )
    $enhancedKeyUsages = [Security.Cryptography.OidCollection]::new()
    [void]$enhancedKeyUsages.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.2'))
    $certificateRequest.CertificateExtensions.Add(
      [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new(
        $enhancedKeyUsages,
        $false
      )
    )
    $csrBytes = $certificateRequest.CreateSigningRequest()
    $csrBody = [Convert]::ToBase64String(
      $csrBytes,
      [Base64FormattingOptions]::InsertLineBreaks
    )
    $csrPem = "-----BEGIN CERTIFICATE REQUEST-----`r`n$csrBody`r`n-----END CERTIFICATE REQUEST-----`r`n"
  }

  $issued = Invoke-EnrollmentAgentApi -Method POST -Path "/enrollment-agent/jobs/$($job.id)/csr" -Body @{
    manufacturer = $adapterManufacturer
    model = $adapterModel
    deviceSerial = $DeviceSerial.Trim()
    providerName = $ProviderName
    containerId = $containerName
    assuranceLevel = 'REMOVABLE_KEY_CONTAINER'
    csrPem = $csrPem
  }
  [IO.File]::WriteAllText($certificatePath, [string]$issued.certificate, [Text.UTF8Encoding]::new($false))
  $chainMatches = [regex]::Matches(
    [string]$issued.certificateChain,
    '-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----'
  )
  foreach ($chainMatch in $chainMatches) {
    $chainPath = Join-Path $chainDirectory "$([guid]::NewGuid()).pem"
    [IO.File]::WriteAllText($chainPath, $chainMatch.Value, [Text.UTF8Encoding]::new($false))
    $chainCertificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($chainPath)
    if ($chainCertificate.Subject -eq $chainCertificate.Issuer) {
      $trustedRoot = Get-ChildItem Cert:\CurrentUser\Root |
        Where-Object Thumbprint -eq $chainCertificate.Thumbprint |
        Select-Object -First 1
      if ($null -eq $trustedRoot) {
        throw "The project root CA is not trusted in Cert:\CurrentUser\Root: $($chainCertificate.Subject)"
      }
    } else {
      $knownIntermediate = Get-ChildItem Cert:\CurrentUser\CA |
        Where-Object Thumbprint -eq $chainCertificate.Thumbprint |
        Select-Object -First 1
      if ($null -eq $knownIntermediate) {
        Import-Certificate -FilePath $chainPath -CertStoreLocation Cert:\CurrentUser\CA | Out-Null
      }
    }
  }
  $publicCertificate = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem(
    [string]$issued.certificate
  )
  $boundCertificate = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey(
    $publicCertificate,
    $hardwareKey
  )
  $boundCertificate.FriendlyName = "$($job.username) PAM hardware token"
  $store = [Security.Cryptography.X509Certificates.X509Store]::new(
    [Security.Cryptography.X509Certificates.StoreName]::My,
    [Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
  )
  try {
    $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    $store.Add($boundCertificate)
  } finally {
    $store.Close()
  }
  $installedThumbprint = $boundCertificate.Thumbprint
  $boundCertificate.Dispose()
  $publicCertificate.Dispose()
  $installed = Get-ChildItem Cert:\CurrentUser\My | Where-Object Thumbprint -eq $installedThumbprint | Select-Object -First 1
  if ($null -eq $installed -or -not $installed.HasPrivateKey) {
    throw 'Issued certificate is not bound to the Rutoken private key.'
  }
  $rsa = $null
  try {
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($installed)
    if ($null -eq $rsa) { throw 'Rutoken private key is unavailable for proof-of-possession.' }
    $challenge = [Convert]::FromBase64String([string]$issued.challenge)
    $signature = $rsa.SignData(
      $challenge,
      [Security.Cryptography.HashAlgorithmName]::SHA256,
      [Security.Cryptography.RSASignaturePadding]::Pkcs1
    )
  } finally {
    if ($null -ne $rsa) { $rsa.Dispose() }
  }
  $completed = Invoke-EnrollmentAgentApi -Method POST -Path "/enrollment-agent/jobs/$($job.id)/proof" -Body @{
    challenge = [string]$issued.challenge
    signature = [Convert]::ToBase64String($signature)
  }
  $registrationCompleted = $true

  Write-Output "Token registration completed with state: $($completed.status)"
  Write-Output "Installed certificate: $($installed.FriendlyName)"
  Write-Output "Certificate serial: $($installed.SerialNumber)"
  if (-not [string]::IsNullOrWhiteSpace([string]$job.testRebindSourceCertificateSerial)) {
    Move-ConflictingDemoCertificatesToArchive -Username ([string]$job.username) -KeepThumbprint $installedThumbprint
    Move-CertificateToArchiveBySerial -CertificateSerial ([string]$job.testRebindSourceCertificateSerial)
    if (([string]$job.testRebindSourceOwner) -ne ([string]$job.username)) {
      Restore-SourceSoftwareCertificate `
        -Username ([string]$job.testRebindSourceOwner) `
        -HardwareCertificateSerial ([string]$job.testRebindSourceCertificateSerial)
    }
  }
  Write-Output 'The token is FIRST_USE_PENDING until its owner completes the first mTLS login.'
  Write-Output 'The hardware token is now the primary authentication method for its owner.'
  Write-Output 'If the browser was already open, fully restart it and select the newly installed hardware certificate instead of the archived software certificate.'
  Write-Output 'No PIN or private key was sent to the backend or written to the project.'
} catch {
  $registrationError = $_
  if (-not $registrationCompleted -and $script:enrollmentSecret -match '^[A-Za-z0-9_-]{43}$') {
    try {
      Invoke-EnrollmentAgentApi `
        -Method POST `
        -Path "/enrollment-agent/jobs/$RequestId/abort" `
        -Body @{ message = ([string]$registrationError.Exception.Message).Substring(0, [Math]::Min(500, ([string]$registrationError.Exception.Message).Length)) } |
        Out-Null
    } catch {
      Write-Warning 'Сервер не смог зарегистрировать ошибку попытки. Перед повторением скачайте новый скрипт из консоли.'
    }
  }
  throw $registrationError
} finally {
  if ($null -ne $hardwareKey) {
    $hardwareKey.Dispose()
  }
  if (-not $registrationCompleted -and $null -ne $installedThumbprint) {
    $failedCertificate = Get-ChildItem Cert:\CurrentUser\My |
      Where-Object Thumbprint -eq $installedThumbprint |
      Select-Object -First 1
    if ($null -ne $failedCertificate) {
      $failedStore = [Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
      try {
        $failedStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $failedStore.Remove($failedCertificate)
      } finally {
        $failedStore.Close()
      }
    }
  }
  if (-not $registrationCompleted -and -not [string]::IsNullOrWhiteSpace($containerName)) {
    & certutil.exe -user -csp $ProviderName -delkey $containerName 2>$null | Out-Null
  }
  if (Test-Path -LiteralPath $temporaryDirectory) {
    Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force
  }
  $script:enrollmentSecret = $null
  Remove-Variable -Name EnrollmentSecret -Scope Script -Force -ErrorAction SilentlyContinue
  if ($DownloadedEnrollmentScript -and -not [string]::IsNullOrWhiteSpace($PSCommandPath)) {
    Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue
  }
}
