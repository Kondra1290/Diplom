[CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='High')]
param(
  [string]$StationCertificateSubject = 'CN=pam-enrollment-station-01',
  [Parameter(Mandatory=$true)]
  [ValidatePattern('^[A-Fa-f0-9]{40,64}$')]
  [string]$ReplacementThumbprint
)

$ErrorActionPreference = 'Stop'
$normalizedThumbprint = $ReplacementThumbprint.Replace(' ', '').ToUpperInvariant()
$replacement = Get-ChildItem Cert:\LocalMachine\My |
  Where-Object {
    $_.Thumbprint -eq $normalizedThumbprint -and
    $_.Subject -eq $StationCertificateSubject -and
    $_.HasPrivateKey -and
    $_.NotAfter -gt (Get-Date)
  } |
  Select-Object -First 1

if ($null -eq $replacement) {
  throw 'A valid replacement Enrollment Station certificate with a private key was not found in Cert:\LocalMachine\My. Nothing was removed.'
}

$legacyCertificates = @(Get-ChildItem Cert:\CurrentUser\My | Where-Object {
  $_.Subject -eq $StationCertificateSubject
})

if ($legacyCertificates.Count -eq 0) {
  Write-Output 'No Enrollment Station certificate remains in Cert:\CurrentUser\My.'
  return
}

foreach ($certificate in $legacyCertificates) {
  if ($PSCmdlet.ShouldProcess(
    "Cert:\CurrentUser\My\$($certificate.Thumbprint)",
    'Remove legacy Enrollment Station certificate from the browser-visible user store'
  )) {
    Remove-Item -LiteralPath $certificate.PSPath -Force
    Write-Output "Removed browser-visible Enrollment Station certificate: $($certificate.Thumbprint)"
  }
}
