[CmdletBinding()]
param(
  [string]$ApiUrl = 'https://diplom.demo.test:3000',
  [string]$TemplateUsername = 'testuser1',
  [string]$UsernamePrefix = 'testuser',
  [ValidateRange(1, 50)][int]$Count = 10,
  [string]$FirstName = '',
  [string]$Surname = '',
  [string]$PfxPassword = '12345678',
  [switch]$SkipProjectRestart
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'load-testing-users.common.ps1')

# Keep the source Windows PowerShell 5.1 compatible without relying on a BOM.
# Base64 decodes to the UTF-8 text "Test" in Russian.
$defaultPersonName = [Text.Encoding]::UTF8.GetString(
  [Convert]::FromBase64String('0KLQtdGB0YI=')
)
if ([string]::IsNullOrWhiteSpace($FirstName)) { $FirstName = $defaultPersonName }
if ([string]::IsNullOrWhiteSpace($Surname)) { $Surname = $defaultPersonName }

$certificateDirectory = Join-Path $projectRoot 'backend\certs\testing'
$adminPfxPath = Join-Path $certificateDirectory 'admin1-testing.pfx'
$caPath = Join-Path $projectRoot 'backend\certs\ca-cert.pem'
$certificateScript = Join-Path $PSScriptRoot 'create-testing-client-certificates.ps1'
$projectScript = Join-Path $projectRoot 'project.ps1'
$usernames = @(Get-LoadTestingUsernames -Prefix $UsernamePrefix -Count $Count)
$users = @(Invoke-PamApiViaNode -ApiUrl $ApiUrl -PfxPath $adminPfxPath `
  -PfxPassword $PfxPassword -CaPath $caPath -Method GET -Path '/admin/users')
  $template = $users | Where-Object { $_.username -eq $TemplateUsername } | Select-Object -First 1
  if ($null -eq $template) {
    throw "Template user $TemplateUsername was not found in the PAM user list."
  }
  if (@($template.resourceAccesses).Count -eq 0) {
    throw "Template user $TemplateUsername does not have resource assignments."
  }

  $knownUsers = @{}
  foreach ($user in $users) { $knownUsers[[string]$user.username] = $true }

  $templateResourceAccesses = @(
    foreach ($assignment in @($template.resourceAccesses)) {
      $copy = [ordered]@{
        resourceCode = [string]$assignment.resourceCode
        credentialReferenceId = [string]$assignment.credentialReferenceId
        accessLevel = [string]$assignment.accessLevel
      }
      if ($null -ne $assignment.accessPolicy) {
        $copy.accessPolicy = [ordered]@{
          allowedCidrs = @($assignment.accessPolicy.allowedCidrs | ForEach-Object { [string]$_ })
          timezone = [string]$assignment.accessPolicy.timezone
          startHour = [int]$assignment.accessPolicy.startHour
          endHour = [int]$assignment.accessPolicy.endHour
          allowedWeekdays = @($assignment.accessPolicy.allowedWeekdays | ForEach-Object { [string]$_ })
        }
      }
      $copy
    }
  )

  foreach ($username in $usernames) {
    if ($knownUsers.ContainsKey($username)) {
      Write-Output "User already exists, keeping current assignments: $username"
      continue
    }

    $body = [ordered]@{
      username = $username
      firstName = $FirstName
      surname = $Surname
      resourceAccesses = $templateResourceAccesses
      systemAdministrator = $false
    }
    Write-Output "Creating $username with $(@($templateResourceAccesses).Count) resource assignment(s)."
    $created = Invoke-PamApiViaNode `
      -ApiUrl $ApiUrl -PfxPath $adminPfxPath -PfxPassword $PfxPassword -CaPath $caPath `
      -Method POST `
      -Path '/admin/users' `
      -Body $body
    Write-Output "Created load-testing user: $($created.username)"
  }

$missingCertificates = @(
  $usernames | Where-Object {
    -not (Test-Path -LiteralPath (Join-Path $certificateDirectory "$_-testing-cert.pem")) -or
    -not (Test-Path -LiteralPath (Join-Path $certificateDirectory "$_-testing.pfx"))
  }
)

if ($missingCertificates.Count -gt 0) {
  $existingOwners = @(
    Get-ChildItem -LiteralPath $certificateDirectory -Filter '*-testing-cert.pem' -File |
      ForEach-Object { $_.BaseName -replace '-testing-cert$', '' }
  )
  $certificateOwners = @($existingOwners + $usernames | Sort-Object -Unique)
  Write-Output 'Rotating the complete hidden testing-certificate set.'
  & $certificateScript `
    -Username $certificateOwners `
    -PfxPassword $PfxPassword `
    -Renew
  if ($LASTEXITCODE -ne 0) {
    throw "Testing certificate creation failed with exit code $LASTEXITCODE."
  }

  if (-not $SkipProjectRestart) {
    & $projectScript Restart
    if ($LASTEXITCODE -ne 0) {
      throw "Project restart failed with exit code $LASTEXITCODE."
    }
  } else {
    Write-Warning 'Restart the project before using the new testing certificates.'
  }
} else {
  Write-Output 'All requested testing certificates already exist; certificate rotation was skipped.'
}

Write-Output "Load-testing users ready: $($usernames -join ', ')"
Write-Output "Testing PFX directory: $certificateDirectory"
