export function normalizeCertificateSerialNumber(serialNumber: string): string {
  return serialNumber.replaceAll(':', '').trim().toUpperCase();
}

export function normalizeCertificateFingerprint(fingerprint: string): string {
  return fingerprint.replace(/[^0-9a-f]/gi, '').toUpperCase();
}
