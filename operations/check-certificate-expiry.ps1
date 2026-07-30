param(
  [ValidateRange(1, 365)]
  [int]$WarningDays = 30,
  [switch]$FailOnWarning
)

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$certificateDirectory = Join-Path $projectRoot 'backend\certs'

if (-not (Test-Path -LiteralPath $certificateDirectory -PathType Container)) {
  throw "Certificate directory was not found: $certificateDirectory"
}

$now = [DateTime]::UtcNow
$certificates = @(
  Get-ChildItem -LiteralPath $certificateDirectory -File |
    Where-Object { $_.Extension -in @('.pem', '.crt', '.cer') } |
    ForEach-Object {
      try {
        $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
          $_.FullName
        )
        $notAfter = $certificate.NotAfter.ToUniversalTime()
        $daysRemaining = [Math]::Floor(($notAfter - $now).TotalDays)
        $status = if ($notAfter -le $now) {
          'EXPIRED'
        } elseif ($daysRemaining -le $WarningDays) {
          'EXPIRING'
        } else {
          'VALID'
        }

        [pscustomobject]@{
          File = $_.Name
          Subject = $certificate.GetNameInfo(
            [Security.Cryptography.X509Certificates.X509NameType]::SimpleName,
            $false
          )
          SerialNumber = $certificate.SerialNumber
          NotAfter = $notAfter.ToString('yyyy-MM-dd HH:mm:ssZ')
          DaysRemaining = $daysRemaining
          Status = $status
        }
      } catch {
        # Ignore PEM files that are not X.509 certificates.
      }
    }
)

if ($certificates.Count -eq 0) {
  throw "No X.509 certificates were found in $certificateDirectory"
}

$certificates |
  Sort-Object DaysRemaining |
  Format-Table File, Subject, NotAfter, DaysRemaining, Status -AutoSize

$warnings = @(
  $certificates |
    Where-Object { $_.Status -ne 'VALID' }
)

if ($warnings.Count -gt 0) {
  Write-Warning "$($warnings.Count) certificate(s) are expired or expire within $WarningDays days."

  if ($FailOnWarning) {
    exit 1
  }
} else {
  Write-Output "All certificates are valid for more than $WarningDays days."
}
