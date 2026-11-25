import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { TokenEnrollmentScriptService } from './token-enrollment-script.service';

describe('TokenEnrollmentScriptService', () => {
  it('embeds one request and one bootstrap secret into a self-contained script', () => {
    const service = new TokenEnrollmentScriptService();
    const script = service.render(
      {
        enrollment: {
          id: '11111111-1111-4111-8111-111111111111',
          username: 'ivanov',
        } as never,
        enrollmentSecret: 'A'.repeat(43),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        agentApiUrl: 'https://pam.example.test:3443',
      },
      '985947052',
    );

    expect(script).toContain('@echo off');
    expect(script).toContain('chcp 65001 >nul');
    expect(script).toContain('powershell.exe -NoLogo -NoProfile');
    expect(script).toContain('# __PAM_POWERSHELL_PAYLOAD__');
    expect(script).toContain(
      "$RequestId = '11111111-1111-4111-8111-111111111111'",
    );
    expect(script).toContain(`$EnrollmentSecret = '${'A'.repeat(43)}'`);
    expect(script).toContain("$DeviceSerial = '985947052'");
    expect(script).toContain('$DownloadedEnrollmentScript = $true');
    expect(script).toContain('PAM-token-enrollment-last.log');
    expect(script).toContain(
      'Регистрация аппаратного токена успешно завершена.',
    );
    expect(script).toContain('Регистрация аппаратного токена не выполнена:');
    expect(script).toContain('PAM_INSTALLER_NONINTERACTIVE');
    expect(script).not.toContain('Выполняется регистрация');
    expect(script).not.toContain('Write-Host ([string]$_)');
    expect(script).toContain('WScript.Shell');
    expect(script).toContain("'Регистрация аппаратного токена'");
    expect(script).not.toContain('pause >nul');
    expect(script).toContain('/claim');
    expect(script).toContain(
      'Remove-Variable -Name EnrollmentSecret -Scope Script -Force',
    );
    expect(script).toContain(
      'Это поддерживаемый сценарий; регистрация продолжается с тем же ключом',
    );
    expect(script).toContain(
      'CSR успешно сформирован с использованием закрытого ключа Рутокен',
    );
    expect(script).toContain(
      'До первого успешного входа он не считается активной привязкой',
    );
    expect(script).toContain('$completed.activationExpiresAt');
    expect(script).toContain("ToString('yyyy-MM-dd HH:mm:ss zzz')");
    expect(script).not.toContain('$EnrollmentSecret = $null');
    expect(script).not.toContain('$script:runtimeEnrollmentSecret = $null');
    expect(script).not.toContain('\uFEFF');
    expect(script).not.toContain('# __PAM_DOWNLOADED_CONFIGURATION__');
  });

  it('runs the downloaded command file without changing the system execution policy', () => {
    if (process.platform !== 'win32') return;

    const service = new TokenEnrollmentScriptService();
    const wrap = Reflect.get(service, 'wrapInCommandLauncher') as (
      powerShell: string,
    ) => string;
    const directory = mkdtempSync(join(tmpdir(), 'pam-enrollment-launcher-'));
    const commandPath = join(directory, 'Регистрация-токена-test.cmd');

    try {
      writeFileSync(
        commandPath,
        Reflect.apply(wrap, service, ["Write-Output 'launcher-ok'"]),
        'utf8',
      );
      const output = execFileSync('cmd.exe', ['/d', '/c', commandPath], {
        encoding: 'utf8',
        env: { ...process.env, PAM_INSTALLER_NONINTERACTIVE: '1' },
      });

      expect(output.trim()).toBe(
        'Регистрация аппаратного токена успешно завершена.',
      );
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1500);
      expect(existsSync(commandPath)).toBe(false);
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });

  it('shows one error message when the downloaded command fails', () => {
    if (process.platform !== 'win32') return;

    const service = new TokenEnrollmentScriptService();
    const wrap = Reflect.get(service, 'wrapInCommandLauncher') as (
      powerShell: string,
    ) => string;
    const directory = mkdtempSync(join(tmpdir(), 'pam-enrollment-launcher-'));
    const commandPath = join(directory, 'Регистрация-токена-error.cmd');

    try {
      writeFileSync(
        commandPath,
        Reflect.apply(wrap, service, ["throw 'проверочная ошибка'"]),
        'utf8',
      );
      const result = spawnSync('cmd.exe', ['/d', '/c', commandPath], {
        encoding: 'utf8',
        env: { ...process.env, PAM_INSTALLER_NONINTERACTIVE: '1' },
      });
      const lines = result.stdout
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean);

      expect(result.status).toBe(1);
      expect(result.stderr.trim()).toBe('');
      expect(lines).toHaveLength(1);
      expect(lines[0]).toContain(
        'Регистрация аппаратного токена не выполнена:',
      );
      expect(lines[0]).toContain('проверочная ошибка');
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
  });
});
