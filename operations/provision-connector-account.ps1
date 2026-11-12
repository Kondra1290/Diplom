[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [ValidateLength(2, 255)]
  [string]$Label,

  [Parameter(Mandatory)]
  [ValidatePattern('^(https|ssh)://[^\s]+$')]
  [string]$TargetUrl,

  [ValidateSet('http_basic', 'demo_cookie_proxy', 'grafana_basic_proxy', 'form_cookie_proxy', 'ssh_broker', 'mail_broker')]
  [string]$ConnectorType = 'form_cookie_proxy',

  [string]$Username
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$backendRoot = Join-Path $projectRoot 'backend'
$provisionScript = Join-Path $backendRoot 'scripts\provision-credential-reference.mjs'
$temporaryRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
$temporaryDirectory = Join-Path $temporaryRoot "pam-connector-account-$([Guid]::NewGuid().ToString('N'))"

function ConvertFrom-ProtectedString {
  param([Parameter(Mandatory)][Security.SecureString]$Value)

  $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
  try {
    return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
  } finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
  }
}

if (-not $Username) {
  $Username = Read-Host 'Логин служебной учётной записи целевого сервиса'
}
if (-not $Username) {
  throw 'Логин служебной учётной записи не может быть пустым.'
}

$secretPrompt = if ($ConnectorType -eq 'mail_broker') { 'Обновляемый OAuth refresh token Microsoft' } else { 'Пароль служебной учётной записи целевого сервиса' }
$securePassword = Read-Host $secretPrompt -AsSecureString
$password = ConvertFrom-ProtectedString $securePassword
if (-not $password) {
  throw 'Пароль служебной учётной записи не может быть пустым.'
}

New-Item -ItemType Directory -Path $temporaryDirectory | Out-Null
try {
  $secretPath = Join-Path $temporaryDirectory 'credential.json'
  $serialized = @{ username = $Username; password = $password } | ConvertTo-Json -Compress
  try {
    [IO.File]::WriteAllText(
      $secretPath,
      $serialized,
      [Text.UTF8Encoding]::new($false)
    )
  } finally {
    $serialized = $null
  }

  Push-Location $backendRoot
  try {
    & (Get-Command node.exe).Source $provisionScript `
      --label $Label `
      --connector-type $ConnectorType `
      --target-url $TargetUrl `
      --secret "root=$secretPath"
    if ($LASTEXITCODE -ne 0) {
      throw "Регистрация служебной учётной записи завершилась с кодом $LASTEXITCODE."
    }
  } finally {
    Pop-Location
  }
} finally {
  $password = $null
  $resolvedTemporaryDirectory = [IO.Path]::GetFullPath($temporaryDirectory)
  if (
    $resolvedTemporaryDirectory.StartsWith($temporaryRoot, [StringComparison]::OrdinalIgnoreCase) -and
    (Split-Path -Leaf $resolvedTemporaryDirectory) -match '^pam-connector-account-[a-f0-9]{32}$' -and
    (Test-Path -LiteralPath $resolvedTemporaryDirectory)
  ) {
    Remove-Item -LiteralPath $resolvedTemporaryDirectory -Recurse -Force
  }
}

Write-Output 'Учётная запись сохранена в Vault по непрозрачной ссылке. Обновите каталог ресурсов в консоли управления.'
