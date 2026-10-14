import { Injectable, InternalServerErrorException } from '@nestjs/common';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import type { SoftwareCertificateEnrollmentTicket } from './software-certificate-enrollment.service';

const CONFIGURATION_MARKER = '# __PAM_SOFTWARE_CERTIFICATE_CONFIGURATION__';
const PAYLOAD_MARKER = '# __PAM_SOFTWARE_CERTIFICATE_PAYLOAD__';

@Injectable()
export class SoftwareCertificateEnrollmentScriptService {
  render(ticket: SoftwareCertificateEnrollmentTicket): string {
    const templatePath = resolve(
      process.cwd(),
      '..',
      'operations',
      'software-certificate-enrollment.ps1',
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
    const caPath = resolve(
      process.cwd(),
      process.env.HTTPS_CA_PATH ?? 'certs/ca-cert.pem',
    );
    if (!existsSync(caPath)) {
      throw new InternalServerErrorException(
        'Корневой сертификат HTTPS для файла установки не найден',
      );
    }
    const caBase64 = readFileSync(caPath).toString('base64');
    const configured = source.replace(
      CONFIGURATION_MARKER,
      [
        `$ApiUrl = ${this.quote(ticket.agentApiUrl)}`,
        `$RequestId = ${this.quote(ticket.enrollment.id)}`,
        `$Username = ${this.quote(ticket.enrollment.username)}`,
        `$DeviceId = ${this.quote(ticket.enrollment.trustedDeviceId)}`,
        `$EnrollmentSecret = ${this.quote(ticket.enrollmentSecret)}`,
        `$DeviceChallenge = ${this.quote(ticket.deviceChallenge)}`,
        `$ServerCaBase64 = ${this.quote(caBase64)}`,
      ].join('\r\n'),
    );
    const launcher = [
      '@echo off',
      'setlocal EnableExtensions',
      'set "PAM_CERTIFICATE_FILE=%~f0"',
      `powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "$source=$env:PAM_CERTIFICATE_FILE; $marker='${PAYLOAD_MARKER}'; $raw=[IO.File]::ReadAllText($source); $i=$raw.LastIndexOf($marker,[StringComparison]::Ordinal); if($i -lt 0){throw 'Файл установки сертификата повреждён'}; $payload=$raw.Substring($i+$marker.Length).TrimStart([char]13,[char]10); $temporary=Join-Path $env:TEMP ('pam-certificate-'+[guid]::NewGuid().ToString('N')+'.ps1'); [IO.File]::WriteAllText($temporary,$payload,[Text.UTF8Encoding]::new($true)); try { & powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $temporary; $code=$LASTEXITCODE } finally { Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue }; exit $code"`,
      'set "PAM_EXIT_CODE=%ERRORLEVEL%"',
      'start "" /b powershell.exe -NoLogo -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 1; Remove-Item -LiteralPath $env:PAM_CERTIFICATE_FILE -Force -ErrorAction SilentlyContinue" >nul 2>nul',
      'exit /b %PAM_EXIT_CODE%',
      PAYLOAD_MARKER,
    ].join('\r\n');
    return `${launcher}\r\n${configured}`;
  }

  private quote(value: string): string {
    return `'${value.replaceAll("'", "''")}'`;
  }
}
