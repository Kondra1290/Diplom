import { SoftwareCertificateEnrollmentScriptService } from './software-certificate-enrollment-script.service';

describe('SoftwareCertificateEnrollmentScriptService', () => {
  it('creates a one-time command file without exposing a private key', () => {
    const service = new SoftwareCertificateEnrollmentScriptService();
    const commandFile = service.render({
      enrollment: {
        id: '11111111-1111-4111-8111-111111111111',
        username: 'petrov',
        trustedDeviceId: '22222222-2222-4222-8222-222222222222',
        trustedDeviceName: 'Рабочее место',
        status: 'READY',
        requestedBy: 'admin2',
        requestedAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        certificateSerial: null,
        certificateNotAfter: null,
        failureMessage: null,
      },
      enrollmentSecret: 'A'.repeat(43),
      deviceChallenge: Buffer.alloc(32, 1).toString('base64'),
      agentApiUrl: 'https://pam.example.test:3443',
    });

    expect(commandFile).toContain('@echo off');
    expect(commandFile).toContain('# __PAM_SOFTWARE_CERTIFICATE_PAYLOAD__');
    expect(commandFile).toContain("$Username = 'petrov'");
    expect(commandFile).toContain(`$EnrollmentSecret = '${'A'.repeat(43)}'`);
    expect(commandFile).toContain('$ServerCaBase64 =');
    expect(commandFile).toContain('Microsoft Platform Crypto Provider');
    expect(commandFile).toContain('Microsoft Software Key Storage Provider');
    expect(commandFile).toContain('Exportable = FALSE');
    expect(commandFile).toContain("-Operation 'complete'");
    expect(commandFile).not.toContain('PRIVATE KEY');
    expect(commandFile).not.toContain(
      '# __PAM_SOFTWARE_CERTIFICATE_CONFIGURATION__',
    );
  });
});
