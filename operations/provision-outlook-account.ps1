[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [ValidateLength(2, 255)]
  [string]$Label,

  [Parameter(Mandatory)]
  [ValidatePattern('^[^\s@]+@[^\s@]+\.[^\s@]+$')]
  [string]$Mailbox,

  [string]$EnvironmentPath,

  [string]$TargetUrl = 'https://graph.microsoft.com/v1.0/'
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$backendRoot = Join-Path $projectRoot 'backend'
. (Join-Path $PSScriptRoot 'common.ps1')

if (-not $EnvironmentPath) {
  $EnvironmentPath = Join-Path $backendRoot '.env'
}

$settings = Import-EnvironmentSettings -Path $EnvironmentPath
$clientId = $settings['MICROSOFT_CLIENT_ID']
$tenantId = $settings['MICROSOFT_TENANT_ID']
$scopes = $settings['MICROSOFT_MAIL_SCOPES']

if (-not $clientId) {
  throw 'MICROSOFT_CLIENT_ID отсутствует в backend/.env.'
}
if (-not $tenantId) {
  $tenantId = 'organizations'
}
if (-not $scopes) {
  $scopes = 'openid profile email offline_access User.Read Mail.ReadWrite Mail.Send MailboxSettings.ReadWrite'
}

$authority = "https://login.microsoftonline.com/$tenantId/oauth2/v2.0"
$deviceResponse = Invoke-RestMethod `
  -Method Post `
  -Uri "$authority/devicecode" `
  -ContentType 'application/x-www-form-urlencoded' `
  -Body @{ client_id = $clientId; scope = $scopes }

Write-Output $deviceResponse.message
Write-Output 'После подтверждения Microsoft эта команда продолжит работу автоматически.'

$deadline = [DateTimeOffset]::UtcNow.AddSeconds([int]$deviceResponse.expires_in)
$pollSeconds = [Math]::Max(5, [int]$deviceResponse.interval)
$tokenResponse = $null

while ([DateTimeOffset]::UtcNow -lt $deadline) {
  Start-Sleep -Seconds $pollSeconds
  $response = Invoke-WebRequest `
    -Method Post `
    -Uri "$authority/token" `
    -ContentType 'application/x-www-form-urlencoded' `
    -Body @{
      grant_type = 'urn:ietf:params:oauth:grant-type:device_code'
      client_id = $clientId
      device_code = $deviceResponse.device_code
    } `
    -SkipHttpErrorCheck
  $payload = $response.Content | ConvertFrom-Json

  if ($response.StatusCode -eq 200) {
    $tokenResponse = $payload
    break
  }

  if ($payload.error -eq 'slow_down') {
    $pollSeconds += 5
  } elseif ($payload.error -notin @('authorization_pending', 'slow_down')) {
    throw "Microsoft OAuth завершился ошибкой: $($payload.error_description ?? $payload.error)"
  }
}

if (-not $tokenResponse -or -not $tokenResponse.refresh_token) {
  throw 'Microsoft не вернул refresh token. Проверьте offline_access и настройки public client приложения.'
}

$temporaryRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$temporaryDirectory = Join-Path $temporaryRoot "pam-outlook-account-$([Guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $temporaryDirectory | Out-Null

try {
  $secretPath = Join-Path $temporaryDirectory 'credential.json'
  $secretJson = @{
    username = $Mailbox.Trim().ToLowerInvariant()
    password = [string]$tokenResponse.refresh_token
  } | ConvertTo-Json -Compress

  try {
    [IO.File]::WriteAllText(
      $secretPath,
      $secretJson,
      [Text.UTF8Encoding]::new($false)
    )
  } finally {
    $secretJson = $null
    $tokenResponse.refresh_token = $null
  }

  Push-Location $backendRoot
  try {
    & (Get-Command node.exe).Source '.\scripts\provision-credential-reference.mjs' `
      --label $Label `
      --connector-type mail_broker `
      --target-url $TargetUrl `
      --secret "root=$secretPath"
    if ($LASTEXITCODE -ne 0) {
      throw "Регистрация Outlook mailbox завершилась с кодом $LASTEXITCODE."
    }
  } finally {
    Pop-Location
  }
} finally {
  $tokenResponse = $null
  $resolvedTemporaryDirectory = [IO.Path]::GetFullPath($temporaryDirectory)
  if (
    $resolvedTemporaryDirectory.StartsWith($temporaryRoot, [StringComparison]::OrdinalIgnoreCase) -and
    (Split-Path -Leaf $resolvedTemporaryDirectory) -match '^pam-outlook-account-[a-f0-9]{32}$' -and
    (Test-Path -LiteralPath $resolvedTemporaryDirectory)
  ) {
    Remove-Item -LiteralPath $resolvedTemporaryDirectory -Recurse -Force
  }
}

Write-Output 'Outlook mailbox зарегистрирован. Назначьте учётную запись ресурсу или пользователю в консоли управления.'
