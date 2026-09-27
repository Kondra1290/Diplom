[CmdletBinding()]
param(
  [ValidateSet('Hide', 'Show')]
  [string]$Action = 'Hide',
  [string]$StationCertificateSubject = 'CN=pam-enrollment-station-01'
)

$ErrorActionPreference = 'Stop'
$store = [Security.Cryptography.X509Certificates.X509Store]::new(
  [Security.Cryptography.X509Certificates.StoreName]::My,
  [Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser
)

try {
  $store.Open(
    [Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite -bor
    [Security.Cryptography.X509Certificates.OpenFlags]::IncludeArchived
  )
  $certificates = @($store.Certificates | Where-Object {
    $_.Subject -eq $StationCertificateSubject -and $_.HasPrivateKey
  })

  if ($certificates.Count -eq 0) {
    throw "Enrollment Station certificate was not found in Cert:\CurrentUser\My: $StationCertificateSubject"
  }

  $archived = $Action -eq 'Hide'
  foreach ($certificate in $certificates) {
    $certificate.Archived = $archived
  }

  if ($archived) {
    Write-Output 'Enrollment Station certificate was hidden from browser certificate choosers.'
    Write-Output 'The certificate and its private key were not deleted. Enrollment Agent can still use them explicitly.'
  } else {
    Write-Output 'Enrollment Station certificate is visible to browser certificate choosers again.'
  }
} finally {
  $store.Close()
}
