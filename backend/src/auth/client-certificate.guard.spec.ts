import {
  extractClientCertificateIdentity,
  isHardwareAdminCertificateAllowed,
} from './client-certificate.guard';

describe('extractClientCertificateIdentity', () => {
  it('uses the constrained PAM URI SAN for a Vault-issued hardware certificate', () => {
    expect(
      extractClientCertificateIdentity({
        subject: { CN: 'pam-hardware-client.corp.test' },
        subjectaltname: 'URI:urn:pam:user:ivanov',
      }),
    ).toBe('ivanov');
  });

  it('keeps CN compatibility for existing demonstration certificates', () => {
    expect(
      extractClientCertificateIdentity({ subject: { CN: 'petrov' } }),
    ).toBe('petrov');
  });
});

describe('isHardwareAdminCertificateAllowed', () => {
  const enabledPolicy = {
    ADMIN_HARDWARE_CERTIFICATE_REQUIRED: 'true',
    ADMIN_HARDWARE_USERNAME: 'admin1',
    ADMIN_HARDWARE_CERTIFICATE_SERIALS: 'AA:01, bb02',
  };

  it('does not affect users other than the protected administrator', () => {
    expect(
      isHardwareAdminCertificateAllowed('petrov', 'FF01', enabledPolicy),
    ).toBe(true);
  });

  it('accepts an allowlisted administrator certificate serial', () => {
    expect(
      isHardwareAdminCertificateAllowed('admin1', 'aa01', enabledPolicy),
    ).toBe(true);
    expect(
      isHardwareAdminCertificateAllowed('admin1', 'BB:02', enabledPolicy),
    ).toBe(true);
  });

  it('rejects a different certificate with the same administrator CN', () => {
    expect(
      isHardwareAdminCertificateAllowed('admin1', 'CC03', enabledPolicy),
    ).toBe(false);
  });

  it('fails closed when the hardware policy is enabled without a serial', () => {
    expect(
      isHardwareAdminCertificateAllowed('admin1', 'AA01', {
        ADMIN_HARDWARE_CERTIFICATE_REQUIRED: 'true',
        ADMIN_HARDWARE_USERNAME: 'admin1',
        ADMIN_HARDWARE_CERTIFICATE_SERIALS: '',
      }),
    ).toBe(false);
  });

  it('preserves the existing behavior while the policy is not activated', () => {
    expect(
      isHardwareAdminCertificateAllowed('admin1', 'CC03', {
        ADMIN_HARDWARE_CERTIFICATE_REQUIRED: 'false',
      }),
    ).toBe(true);
  });
});
