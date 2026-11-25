import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { TrustedDeviceEnrollmentPackageService } from './trusted-device-enrollment-package.service';

jest.mock('node:crypto', () => {
  const actual =
    jest.requireActual<typeof import('node:crypto')>('node:crypto');
  return {
    ...actual,
    sign: jest.fn(() => Buffer.from('test-signature')),
    verify: jest.fn(() => true),
  };
});

describe('TrustedDeviceEnrollmentPackageService', () => {
  it('renders one self-extracting installer with safe enrollment payload', () => {
    const service = new TrustedDeviceEnrollmentPackageService();
    jest
      .spyOn(service as unknown as { signingKey(): object }, 'signingKey')
      .mockReturnValue({});
    const bundle = service.create(
      {
        id: '17654a86-9db0-4b13-889f-ceb12eef1e35',
        deviceName: 'WIN-VM',
        inventoryNumber: null,
      },
      {
        enrollmentId: 'a4971b7f-600a-4332-b33d-716a56046b6f',
        enrollmentSecret: 'test-secret',
        deviceId: '550e8400-e29b-41d4-a716-446655440002',
        deviceName: 'WIN-VM',
        validityDays: 365,
        expiresAt: new Date(Date.now() + 15 * 60_000),
        agentApiUrl: 'https://192.168.56.1:3443',
        deviceMtlsUrl: 'https://192.168.56.1:3445/device-auth/start',
        serverCaBase64: readFileSync(
          resolve(process.cwd(), 'certs/ca-cert.pem'),
        ).toString('base64'),
      },
    );
    const installer = bundle.buffer.toString('utf8');
    const payloadMarker = '# __PAM_TRUSTED_WORKSTATION_ZIP__';
    const markerIndex = installer.lastIndexOf(payloadMarker);
    expect(markerIndex).toBeGreaterThan(0);
    const archive = Buffer.from(
      installer.slice(markerIndex + payloadMarker.length).replace(/\s/g, ''),
      'base64',
    ).toString('utf8');
    const deviceReuseBranch = archive.match(
      /\$deviceKeyDirectives = if \(\$reuseExistingKey\) \{([\s\S]*?)\} else \{/,
    )?.[1];
    const localAgentReuseBranch = archive.match(
      /\$localAgentKeyDirectives = if \(\$reuseLocalAgentKey\) \{([\s\S]*?)\} else \{/,
    )?.[1];

    expect(archive).not.toContain('$existingKeyDirectiveMachineKeySet');
    expect(archive).not.toContain('$listeners.OwningProcess');
    expect(deviceReuseBranch).toContain('UseExistingKeySet = TRUE');
    expect(deviceReuseBranch).not.toContain('Exportable');
    expect(localAgentReuseBranch).toContain('UseExistingKeySet = TRUE');
    expect(localAgentReuseBranch).not.toContain('Exportable');
    expect(archive).toContain('foreach ($ownerPid in $listenerProcessIds)');
    expect(archive).toContain("'.enrollment-package-consumed.json'");
    expect(archive).toContain('token-setup-helper.ps1');
    expect(archive).toContain('PamSilentCspEnumerator');
    expect(archive).toContain(
      'This one-time enrollment package has already been used.',
    );
    expect(archive).toMatch(
      /Remove-OneTimeTicket\r?\n\s{2}Write-ConsumedMarker/,
    );
    expect(installer).toMatch(/^@echo off\r\n/);
    expect(installer).toContain('PAM_WORKSTATION_INSTALLER');
    expect(installer).toContain('System.IO.Compression.FileSystem');
    expect(installer).toContain('[IO.Compression.ZipFile]::ExtractToDirectory');
    expect(installer).toContain('Enroll-TrustedWorkstation.ps1');
    expect(installer).toContain('PAM-trusted-workstation-enrollment-last.log');
    expect(installer).toContain(
      'Добавление доверенного рабочего места успешно завершено.',
    );
    expect(installer).toContain(
      'Добавление доверенного рабочего места не выполнено:',
    );
    expect(installer).toContain('PAM_INSTALLER_NONINTERACTIVE');
    expect(installer).not.toContain('Выполняется добавление');
    expect(installer).not.toContain('Write-Host ([string]$_)');
    expect(installer).toContain('WScript.Shell');
    expect(installer).toContain("'Добавление доверенного рабочего места'");
    expect(installer).not.toContain('pause >nul');
    expect(bundle.filename).toBe(
      'trusted-workstation-WIN-VM-17654a86-a4971b7f.cmd',
    );
  });
});
