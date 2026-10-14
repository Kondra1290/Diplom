import { normalizeCertificateSerialNumber } from './certificate-serial';

export interface HardwareCertificateEnvironment {
  ADMIN_HARDWARE_CERTIFICATE_REQUIRED?: string;
  ADMIN_HARDWARE_USERNAME?: string;
  ADMIN_HARDWARE_CERTIFICATE_SERIALS?: string;
  PAM_LOCAL_DEVELOPMENT_MODE?: string;
  HARDWARE_TOKEN_REBIND_TEST_ENABLED?: string;
  TEST_ADMIN_DEMO_CERTIFICATE_SERIALS?: string;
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

function testAdminDemoSerialNumbers(
  environment: HardwareCertificateEnvironment,
): Set<string> {
  return new Set(
    (environment.TEST_ADMIN_DEMO_CERTIFICATE_SERIALS ?? '')
      .split(',')
      .map((item) => normalizeCertificateSerialNumber(item))
      .filter(Boolean),
  );
}

export function isTestAdminDemoCertificateAllowed(
  identity: string,
  serialNumber: string,
  environment: HardwareCertificateEnvironment = process.env,
): boolean {
  const localDevelopment =
    environment.PAM_LOCAL_DEVELOPMENT_MODE?.trim().toLowerCase() === 'true';
  const testRebindEnabled =
    environment.HARDWARE_TOKEN_REBIND_TEST_ENABLED?.trim().toLowerCase() ===
    'true';

  if (!localDevelopment || !testRebindEnabled) return false;
  if (identity !== protectedUsername(environment)) return false;

  return testAdminDemoSerialNumbers(environment).has(
    normalizeCertificateSerialNumber(serialNumber),
  );
}

export function isHardwareAdminCertificateAllowed(
  identity: string,
  serialNumber: string,
  environment: HardwareCertificateEnvironment = process.env,
): boolean {
  if (!isHardwareCertificateRequired(environment)) return true;
  if (identity !== protectedUsername(environment)) return true;

  if (isTestAdminDemoCertificateAllowed(identity, serialNumber, environment)) {
    return true;
  }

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
