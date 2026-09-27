export function normalizeCertificateSerialNumber(serialNumber: string): string {
  return serialNumber.replaceAll(':', '').trim().toUpperCase();
}
