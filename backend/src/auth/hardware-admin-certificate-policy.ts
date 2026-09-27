import { normalizeCertificateSerialNumber } from './certificate-serial';

export interface HardwareCertificateEnvironment {
  ADMIN_HARDWARE_CERTIFICATE_REQUIRED?: string;
  ADMIN_HARDWARE_USERNAME?: string;
  ADMIN_HARDWARE_CERTIFICATE_SERIALS?: string;
}

function isHardwareCertificateRequired(
  environment: HardwareCertificateEnvironment,
): boolean {
  return (
    environment.ADMIN_HARDWARE_CERTIFICATE_REQUIRED?.trim().toLowerCase() ===
    'true'
  );
}

function protectedUsername(
  environment: HardwareCertificateEnvironment,
): string {
  return environment.ADMIN_HARDWARE_USERNAME?.trim() || 'admin1';
}

function allowedSerialNumbers(
  environment: HardwareCertificateEnvironment,
): Set<string> {
  return new Set(
    (environment.ADMIN_HARDWARE_CERTIFICATE_SERIALS ?? '')
      .split(',')
      .map((item) => normalizeCertificateSerialNumber(item))
      .filter(Boolean),
  );
}

export function isHardwareAdminCertificateAllowed(
  identity: string,
  serialNumber: string,
  environment: HardwareCertificateEnvironment = process.env,
): boolean {
  if (!isHardwareCertificateRequired(environment)) return true;
  if (identity !== protectedUsername(environment)) return true;

  return allowedSerialNumbers(environment).has(
    normalizeCertificateSerialNumber(serialNumber),
  );
}

export function isConfiguredHardwareAdminCertificate(
  identity: string,
  serialNumber: string,
  environment: HardwareCertificateEnvironment = process.env,
): boolean {
  if (!isHardwareCertificateRequired(environment)) return false;
  if (identity !== protectedUsername(environment)) return false;

  return allowedSerialNumbers(environment).has(
    normalizeCertificateSerialNumber(serialNumber),
  );
}
