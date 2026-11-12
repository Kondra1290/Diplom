import { Injectable, InternalServerErrorException } from '@nestjs/common';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import type { SoftwareCertificateEnrollmentTicket } from './software-certificate-enrollment.service';

const CONFIGURATION_MARKER = '# __PAM_SOFTWARE_CERTIFICATE_CONFIGURATION__';
const PAYLOAD_MARKER = '# __PAM_SOFTWARE_CERTIFICATE_PAYLOAD__';

@Injectable()
export class SoftwareCertificateEnrollmentScriptService {
  assertAvailable(): void {
    this.readTemplate('WINDOWS');
    this.readTemplate('LINUX');
    this.readServerCa();
  }

  render(ticket: SoftwareCertificateEnrollmentTicket): string {
    return ticket.enrollment.trustedDevicePlatform === 'LINUX'
      ? this.renderLinux(ticket)
      : this.renderWindows(ticket);
  }

  private renderWindows(ticket: SoftwareCertificateEnrollmentTicket): string {
    const source = this.readTemplate('WINDOWS');
    const caBase64 = this.readServerCa().toString('base64');
    const configured = source.replace(
      CONFIGURATION_MARKER,
      [
        `$ApiUrl = ${this.quote(ticket.agentApiUrl)}`,
        `$RequestId = ${this.quote(ticket.enrollment.id)}`,
        `$Username = ${this.quote(ticket.enrollment.username)}`,
        `$DeviceId = ${this.quote(ticket.enrollment.trustedDeviceId)}`,
        `$DeviceCertificateSerial = ${this.quote(ticket.trustedDeviceCertificateSerial)}`,
        `$EnrollmentSecret = ${this.quote(ticket.enrollmentSecret)}`,
        `$DeviceChallenge = ${this.quote(ticket.deviceChallenge)}`,
        `$ServerCaBase64 = ${this.quote(caBase64)}`,
      ].join('\r\n'),
    );
    const launcher = [
      '@echo off',
      'setlocal EnableExtensions',
      'set "PAM_CERTIFICATE_FILE=%~f0"',
      `"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "$source=$env:PAM_CERTIFICATE_FILE; $marker='${PAYLOAD_MARKER}'; $raw=[IO.File]::ReadAllText($source); $i=$raw.LastIndexOf($marker,[StringComparison]::Ordinal); if($i -lt 0){throw 'Файл установки сертификата повреждён'}; $payload=$raw.Substring($i+$marker.Length).TrimStart([char]13,[char]10); $temporary=Join-Path $env:TEMP ('pam-certificate-'+[guid]::NewGuid().ToString('N')+'.ps1'); [IO.File]::WriteAllText($temporary,$payload,[Text.UTF8Encoding]::new($true)); $windowsPowerShell=Join-Path $env:SystemRoot 'System32\\WindowsPowerShell\\v1.0\\powershell.exe'; try { & $windowsPowerShell -NoLogo -NoProfile -ExecutionPolicy Bypass -File $temporary; $code=$LASTEXITCODE } finally { Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue }; exit $code"`,
      'set "PAM_EXIT_CODE=%ERRORLEVEL%"',
      'start "" /b "%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoLogo -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 1; Remove-Item -LiteralPath $env:PAM_CERTIFICATE_FILE -Force -ErrorAction SilentlyContinue" >nul 2>nul',
      'if not "%PAM_EXIT_CODE%"=="0" pause',
      'exit /b %PAM_EXIT_CODE%',
      PAYLOAD_MARKER,
    ].join('\r\n');
    return `${launcher}\r\n${configured}`;
  }

  private renderLinux(ticket: SoftwareCertificateEnrollmentTicket): string {
    const source = this.readTemplate('LINUX');
    const caBase64 = this.readServerCa().toString('base64');
    return source.replace(
      CONFIGURATION_MARKER,
      [
        `ApiUrl=${this.quoteShell(ticket.agentApiUrl)}`,
        `RequestId=${this.quoteShell(ticket.enrollment.id)}`,
        `Username=${this.quoteShell(ticket.enrollment.username)}`,
        `DeviceId=${this.quoteShell(ticket.enrollment.trustedDeviceId)}`,
        `DeviceCertificateSerial=${this.quoteShell(ticket.trustedDeviceCertificateSerial)}`,
        `EnrollmentSecret=${this.quoteShell(ticket.enrollmentSecret)}`,
        `DeviceChallenge=${this.quoteShell(ticket.deviceChallenge)}`,
        `ServerCaBase64=${this.quoteShell(caBase64)}`,
      ].join('\n'),
    );
  }

  private readTemplate(platform: 'WINDOWS' | 'LINUX'): string {
    const templatePath = resolve(
      process.cwd(),
      '..',
      'operations',
      platform === 'WINDOWS'
        ? 'software-certificate-enrollment.ps1'
        : 'software-certificate-enrollment.sh',
    );
    if (!existsSync(templatePath)) {
      throw new InternalServerErrorException(
        'Шаблон автоматической установки сертификата не найден',
      );
    }
    const source = readFileSync(templatePath, 'utf8').replace(/^\uFEFF/, '');
    if (!source.includes(CONFIGURATION_MARKER)) {
      throw new InternalServerErrorException(
        'Шаблон автоматической установки сертификата повреждён',
      );
    }
    return source;
  }

  private readServerCa(): Buffer {
    const caPath = resolve(
      process.cwd(),
      process.env.HTTPS_CA_PATH ?? 'certs/ca-cert.pem',
    );
    if (!existsSync(caPath)) {
      throw new InternalServerErrorException(
        'Корневой сертификат HTTPS для файла установки не найден',
      );
    }
    return readFileSync(caPath);
  }

  private quote(value: string): string {
    return `'${value.replaceAll("'", "''")}'`;
  }

  private quoteShell(value: string): string {
    return `'${value.replaceAll("'", `'"'"'`)}'`;
  }
}
