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
        trustedDevicePlatform: 'WINDOWS',
        status: 'READY',
        requestedBy: 'admin2',
        requestedAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        certificateSerial: null,
        certificateNotAfter: null,
        keyProtection: null,
        keyAttestationLevel: null,
        failureMessage: null,
      },
      enrollmentSecret: 'A'.repeat(43),
      deviceChallenge: Buffer.alloc(32, 1).toString('base64'),
      trustedDeviceCertificateSerial: '01AB23CD',
      agentApiUrl: 'https://pam.example.test:3443',
    });

    expect(commandFile).toContain('@echo off');
    expect(commandFile).toContain(
      'Регистрация программного сертификата успешно завершена.',
    );
    expect(commandFile).toContain(
      'Регистрация программного сертификата не выполнена:',
    );
    expect(commandFile).toContain('PAM_INSTALLER_NONINTERACTIVE');
    expect(commandFile).not.toContain('Выполняется регистрация');
    expect(commandFile).not.toContain('Write-Host ([string]$_)');
    expect(commandFile).toContain('WScript.Shell');
    expect(commandFile).toContain("'Регистрация программного сертификата'");
    expect(commandFile).not.toContain('pause >nul');
    expect(commandFile).toContain('# __PAM_SOFTWARE_CERTIFICATE_PAYLOAD__');
    expect(commandFile).toContain("$Username = 'petrov'");
    expect(commandFile).toContain(`$EnrollmentSecret = '${'A'.repeat(43)}'`);
    expect(commandFile).toContain("$DeviceCertificateSerial = '01AB23CD'");
    expect(commandFile).toContain('$ServerCaBase64 =');
    expect(commandFile).toContain('Microsoft Platform Crypto Provider');
    expect(commandFile).toContain("@('-user','-new','-q',$infPath,$csrPath)");
    expect(commandFile).toContain("@('-user','-accept','-q',$certificatePath)");
    expect(commandFile).toContain("'-repairstore','My'");
    expect(commandFile).not.toContain('Get-Tpm');
    expect(commandFile).toContain(
      'Не удалось создать неэкспортируемый ключ через Microsoft Platform Crypto Provider',
    );
    expect(commandFile).toContain('Ошибка-установки-сертификата-$Username.txt');
    expect(commandFile).toContain(
      "ContentType 'application/json; charset=utf-8'",
    );
    expect(commandFile).toContain('-DisableKeepAlive');
    expect(commandFile).toContain('"Этап: $currentStage"');
    expect(commandFile).toContain("format = 'PAM_TPM_DECLARATION_V1'");
    expect(commandFile).toContain('Cert:\\CurrentUser\\My');
    expect(commandFile).not.toContain('CngKeyOpenOptions]::MachineKey');
    expect(commandFile).toContain('Exportable = FALSE');
    expect(commandFile).toContain("-Operation 'complete'");
    expect(commandFile).not.toContain('PRIVATE KEY');
    expect(commandFile).not.toContain(
      '# __PAM_SOFTWARE_CERTIFICATE_CONFIGURATION__',
    );
  });

  it('creates a standalone Linux installer backed by the TPM2 OpenSSL provider', () => {
    const service = new SoftwareCertificateEnrollmentScriptService();
    const installer = service.render({
      enrollment: {
        id: '11111111-1111-4111-8111-111111111111',
        username: 'petrov',
        trustedDeviceId: '22222222-2222-4222-8222-222222222222',
        trustedDeviceName: 'Linux workstation',
        trustedDevicePlatform: 'LINUX',
        status: 'READY',
        requestedBy: 'admin2',
        requestedAt: new Date().toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        certificateSerial: null,
        certificateNotAfter: null,
        keyProtection: null,
        keyAttestationLevel: null,
        failureMessage: null,
      },
      enrollmentSecret: 'A'.repeat(43),
      deviceChallenge: Buffer.alloc(32, 1).toString('base64'),
      trustedDeviceCertificateSerial: '01AB23CD',
      agentApiUrl: 'https://pam.example.test:3443',
    });

    expect(installer).toContain('#!/usr/bin/env bash');
    expect(installer).toContain("'provider': 'tpm2-openssl'");
    expect(installer).toContain("'platform': 'LINUX'");
    expect(installer).toContain('openssl req -provider tpm2');
    expect(installer).toContain(
      'Регистрация программного сертификата успешно завершена.',
    );
    expect(installer).toContain(
      'Регистрация программного сертификата не выполнена:',
    );
    expect(installer).not.toContain('PRIVATE KEY');
    expect(installer).not.toContain(
      '# __PAM_SOFTWARE_CERTIFICATE_CONFIGURATION__',
    );
  });
});
