import {
  createHash,
  createPrivateKey,
  sign,
  verify,
  X509Certificate,
} from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { ConflictException, Injectable } from '@nestjs/common';

interface EnrollmentTicket {
  enrollmentId: string;
  enrollmentSecret: string;
  deviceId: string;
  deviceName: string;
  validityDays: number;
  expiresAt: Date;
  agentApiUrl: string;
  deviceMtlsUrl: string;
  serverCaBase64: string;
}

interface PackageRequest {
  id: string;
  deviceName: string;
  inventoryNumber: string | null;
}

interface ZipEntry {
  name: string;
  data: Buffer;
}

const EMBEDDED_ZIP_MARKER = '# __PAM_TRUSTED_WORKSTATION_ZIP__';

@Injectable()
export class TrustedDeviceEnrollmentPackageService {
  create(
    request: PackageRequest,
    ticket: EnrollmentTicket,
  ): { buffer: Buffer; sha256: string; filename: string } {
    const operationsRoot = resolve(
      process.cwd(),
      process.env.TRUSTED_DEVICE_PACKAGE_OPERATIONS_PATH ?? '../operations',
    );
    const ca = Buffer.from(ticket.serverCaBase64, 'base64');
    const payloadEntries: ZipEntry[] = [
      {
        name: 'Enroll-TrustedWorkstation.ps1',
        data: this.readRequired(
          resolve(operationsRoot, 'Enroll-TrustedWorkstation.ps1'),
        ),
      },
      {
        name: 'trusted-workstation-agent.ps1',
        data: this.readRequired(
          resolve(operationsRoot, 'trusted-workstation-agent.ps1'),
        ),
      },
      {
        name: 'trusted-workstation-token-auth.ps1',
        data: this.readRequired(
          resolve(operationsRoot, 'trusted-workstation-token-auth.ps1'),
        ),
      },
      {
        name: 'token-setup-helper.ps1',
        data: this.readRequired(
          resolve(operationsRoot, 'token-setup-helper.ps1'),
        ),
      },
      {
        name: 'enrollment-ticket.json',
        data: Buffer.from(
          `${JSON.stringify(
            {
              version: 1,
              requestId: request.id,
              enrollmentId: ticket.enrollmentId,
              enrollmentSecret: ticket.enrollmentSecret,
              deviceId: ticket.deviceId,
              deviceName: ticket.deviceName,
              validityDays: ticket.validityDays,
              expiresAt: ticket.expiresAt.toISOString(),
              agentApiUrl: ticket.agentApiUrl,
              deviceMtlsUrl: ticket.deviceMtlsUrl,
            },
            null,
            2,
          )}\n`,
          'utf8',
        ),
      },
      { name: 'server-ca.cer', data: new X509Certificate(ca).raw },
    ];

    const signerCertificate = this.signerCertificate();
    const manifest = Buffer.from(
      `${JSON.stringify(
        {
          version: 1,
          requestId: request.id,
          enrollmentId: ticket.enrollmentId,
          deviceId: ticket.deviceId,
          deviceName: ticket.deviceName,
          inventoryNumber: request.inventoryNumber,
          createdAt: new Date().toISOString(),
          expiresAt: ticket.expiresAt.toISOString(),
          signatureAlgorithm: 'RSA-SHA256',
          signingCertificateBase64: signerCertificate.raw.toString('base64'),
          files: payloadEntries.map((entry) => ({
            path: entry.name,
            size: entry.data.length,
            sha256: this.sha256(entry.data),
          })),
        },
        null,
        2,
      )}\n`,
      'utf8',
    );
    const signature = sign('RSA-SHA256', manifest, this.signingKey());
    if (
      !verify('RSA-SHA256', manifest, signerCertificate.publicKey, signature)
    ) {
      throw new ConflictException(
        'Ключ подписи пакета не соответствует сертификату HTTPS проекта',
      );
    }
    const zip = createStoredZip([
      ...payloadEntries,
      { name: 'manifest.json', data: manifest },
      {
        name: 'manifest.sig',
        data: Buffer.from(`${signature.toString('base64')}\n`, 'ascii'),
      },
    ]);
    const installer = this.wrapInCommandLauncher(zip);
    return {
      buffer: installer,
      sha256: this.sha256(installer),
      filename: `trusted-workstation-${this.safeFilename(request.deviceName)}-${request.id.slice(0, 8)}-${ticket.enrollmentId.slice(0, 8)}.cmd`,
    };
  }

  private wrapInCommandLauncher(zip: Buffer): Buffer {
    const launcher = [
      '@echo off',
      'setlocal EnableExtensions',
      'chcp 65001 >nul',
      'set "PSModulePath=%SystemRoot%\\system32\\WindowsPowerShell\\v1.0\\Modules;%ProgramFiles%\\WindowsPowerShell\\Modules;%PSModulePath%"',
      'set "PAM_WORKSTATION_INSTALLER=%~f0"',
      "powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command \"$ErrorActionPreference='Stop'; $source=$env:PAM_WORKSTATION_INSTALLER; $parent=Split-Path -Parent $source; $log=Join-Path $parent 'PAM-trusted-workstation-enrollment-last.log'; $temporary=Join-Path $env:TEMP ('pam-trusted-workstation-'+[guid]::NewGuid().ToString('N')); $archive=Join-Path $temporary 'package.zip'; $content=Join-Path $temporary 'package'; $output=@(); $code=1; Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue; try { [void](New-Item -ItemType Directory -Path $temporary -Force); [void](New-Item -ItemType Directory -Path $content -Force); $marker='# __PAM_TRUSTED_WORKSTATION_ZIP__'; $raw=[IO.File]::ReadAllText($source,[Text.Encoding]::UTF8); $markerIndex=$raw.LastIndexOf($marker,[StringComparison]::Ordinal); if($markerIndex -lt 0){throw 'Файл установки доверенного рабочего места повреждён: полезная нагрузка не найдена'}; $encoded=$raw.Substring($markerIndex+$marker.Length) -replace '\\s',''; [IO.File]::WriteAllBytes($archive,[Convert]::FromBase64String($encoded)); Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::ExtractToDirectory($archive,$content); $enrollArguments=@('-NoLogo','-NoProfile','-ExecutionPolicy','Bypass','-File',(Join-Path $content 'Enroll-TrustedWorkstation.ps1')); if($env:PAM_WORKSTATION_VERIFY_ONLY -eq '1'){$enrollArguments += '-VerifyOnly'}; $output=@(& powershell.exe @enrollArguments 2>&1); $code=$LASTEXITCODE } catch { $output=@($_); $code=1 } finally { Remove-Item -LiteralPath $temporary -Recurse -Force -ErrorAction SilentlyContinue }; @($output | ForEach-Object {[string]$_}) | Set-Content -LiteralPath $log -Encoding UTF8; if($code -eq 0){Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue; Write-Host 'Добавление доверенного рабочего места успешно завершено.' -ForegroundColor Green}else{$lines=@($output | ForEach-Object {([string]$_).Trim()} | Where-Object {$_ -and $_ -notmatch '^(At |CategoryInfo|FullyQualifiedErrorId|\\+ |PowerShell transcript)'}); $errorText=if($lines.Count -gt 0){$lines[-1]}else{'Неизвестная ошибка'}; $errorText=(($errorText -replace '^(Exception|RuntimeException):\\s*','') -replace '\\s+',' ').Trim(); Write-Host ('Добавление доверенного рабочего места не выполнено: '+$errorText+' Журнал: '+$log) -ForegroundColor Red}; exit $code\"",
      'set "PAM_EXIT_CODE=%ERRORLEVEL%"',
      "if not \"%PAM_INSTALLER_NONINTERACTIVE%\"==\"1\" powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command \"$log=Join-Path (Split-Path -Parent $env:PAM_WORKSTATION_INSTALLER) 'PAM-trusted-workstation-enrollment-last.log'; if($env:PAM_EXIT_CODE -eq '0'){$message='Добавление доверенного рабочего места успешно завершено.'; $icon=64}else{$lines=@(Get-Content -LiteralPath $log -ErrorAction SilentlyContinue | ForEach-Object {$_.Trim()} | Where-Object {$_ -and $_ -notmatch '^(At |CategoryInfo|FullyQualifiedErrorId|\\+ |PowerShell transcript|\\*+$)'}); $detail=if($lines.Count -gt 0){$lines[-1]}else{'Неизвестная ошибка'}; $message='Добавление доверенного рабочего места не выполнено: '+$detail+' Журнал: '+$log; $icon=16}; try{$shell=New-Object -ComObject WScript.Shell; [void]$shell.Popup($message,0,'Добавление доверенного рабочего места',$icon)}catch{Write-Host $message; [void](Read-Host 'Нажмите Enter для закрытия')}\"",
      'if "%PAM_EXIT_CODE%"=="0" start "" /b powershell.exe -NoLogo -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 1; Remove-Item -LiteralPath $env:PAM_WORKSTATION_INSTALLER -Force -ErrorAction SilentlyContinue" >nul 2>nul',
      'exit /b %PAM_EXIT_CODE%',
      EMBEDDED_ZIP_MARKER,
    ].join('\r\n');
    const encodedZip =
      zip
        .toString('base64')
        .match(/.{1,76}/g)
        ?.join('\r\n') ?? '';
    return Buffer.from(`${launcher}\r\n${encodedZip}\r\n`, 'utf8');
  }

  private readRequired(path: string): Buffer {
    if (!existsSync(path)) {
      throw new ConflictException(
        `Файл автономного пакета регистрации не найден: ${path}`,
      );
    }
    return readFileSync(path);
  }

  private signerCertificate(): X509Certificate {
    const path = this.configuredPath(
      'HTTPS_CERT_PATH',
      'certs/server-cert.pem',
    );
    return new X509Certificate(this.readRequired(path));
  }

  private signingKey() {
    const path = this.configuredPath('HTTPS_KEY_PATH', 'certs/server-key.pem');
    return createPrivateKey(this.readRequired(path));
  }

  private configuredPath(setting: string, fallback: string): string {
    return resolve(process.cwd(), process.env[setting] ?? fallback);
  }

  private sha256(value: Buffer): string {
    return createHash('sha256').update(value).digest('hex').toUpperCase();
  }

  private safeFilename(value: string): string {
    return (
      value
        .trim()
        .replace(/[^A-Za-z0-9А-Яа-яЁё._-]+/g, '-')
        .replace(/^-+|-+$/g, '') || 'device'
    ).slice(0, 64);
  }
}

function createStoredZip(entries: ZipEntry[]): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;
  const now = new Date();
  const dosTime =
    (now.getHours() << 11) | (now.getMinutes() << 5) | (now.getSeconds() >> 1);
  const dosDate =
    ((now.getFullYear() - 1980) << 9) |
    ((now.getMonth() + 1) << 5) |
    now.getDate();

  for (const entry of entries) {
    if (!/^[A-Za-z0-9._-]+$/.test(entry.name)) {
      throw new Error(`Unsafe ZIP entry name: ${entry.name}`);
    }
    const name = Buffer.from(entry.name, 'utf8');
    const checksum = crc32(entry.data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0800, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt16LE(dosTime, 10);
    local.writeUInt16LE(dosDate, 12);
    local.writeUInt32LE(checksum, 14);
    local.writeUInt32LE(entry.data.length, 18);
    local.writeUInt32LE(entry.data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    localParts.push(local, name, entry.data);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0800, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(dosTime, 12);
    central.writeUInt16LE(dosDate, 14);
    central.writeUInt32LE(checksum, 16);
    central.writeUInt32LE(entry.data.length, 20);
    central.writeUInt32LE(entry.data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    centralParts.push(central, name);
    offset += local.length + name.length + entry.data.length;
  }

  const centralDirectory = Buffer.concat(centralParts);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(0, 4);
  end.writeUInt16LE(0, 6);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralDirectory.length, 12);
  end.writeUInt32LE(offset, 16);
  end.writeUInt16LE(0, 20);
  return Buffer.concat([...localParts, centralDirectory, end]);
}

const crcTable = Array.from({ length: 256 }, (_, index) => {
  let value = index;
  for (let bit = 0; bit < 8; bit++) {
    value = (value & 1) !== 0 ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
  }
  return value >>> 0;
});

function crc32(value: Buffer): number {
  let crc = 0xffffffff;
  for (const byte of value) crc = crcTable[(crc ^ byte) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}
