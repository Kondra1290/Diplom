import { Injectable, InternalServerErrorException } from '@nestjs/common';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import type { EnrollmentTicketResult } from './token-enrollment.service';

const CONFIGURATION_MARKER = '# __PAM_DOWNLOADED_CONFIGURATION__';
const POWERSHELL_PAYLOAD_MARKER = '# __PAM_POWERSHELL_PAYLOAD__';

@Injectable()
export class TokenEnrollmentScriptService {
  render(ticket: EnrollmentTicketResult, deviceSerial: string): string {
    const source = readFileSync(this.resolveTemplatePath(), 'utf8').replace(
      /^\uFEFF/,
      '',
    );
    if (!source.includes(CONFIGURATION_MARKER)) {
      throw new InternalServerErrorException(
        'Шаблон одноразового скрипта регистрации повреждён',
      );
    }

    const configuration = [
      `$ApiUrl = ${this.quote(ticket.agentApiUrl)}`,
      `$RequestId = ${this.quote(ticket.enrollment.id)}`,
      `$DeviceSerial = ${this.quote(deviceSerial.trim())}`,
      `$EnrollmentSecret = ${this.quote(ticket.enrollmentSecret)}`,
      '$DownloadedEnrollmentScript = $true',
    ].join('\r\n');

    const configuredPowerShell = source.replace(
      CONFIGURATION_MARKER,
      configuration,
    );

    return this.wrapInCommandLauncher(configuredPowerShell);
  }

  private wrapInCommandLauncher(powerShell: string): string {
    const launcher = [
      '@echo off',
      'setlocal EnableExtensions',
      'chcp 65001 >nul',
      'set "PAM_ENROLLMENT_FILE=%~f0"',
      "powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command \"$source=$env:PAM_ENROLLMENT_FILE; $log=Join-Path (Split-Path -Parent $source) 'PAM-token-enrollment-last.log'; $temporary=$null; $output=@(); $code=1; Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue; try { $marker='# __PAM_POWERSHELL_PAYLOAD__'; $raw=[IO.File]::ReadAllText($source); $markerIndex=$raw.LastIndexOf($marker,[StringComparison]::Ordinal); if($markerIndex -lt 0){throw 'Файл регистрации аппаратного токена повреждён'}; $payload=$raw.Substring($markerIndex+$marker.Length).TrimStart([char]13,[char]10); $temporary=Join-Path $env:TEMP ('pam-token-enrollment-'+[guid]::NewGuid().ToString('N')+'.ps1'); [IO.File]::WriteAllText($temporary,$payload,[Text.UTF8Encoding]::new($true)); $output=@(& powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File $temporary 2>&1); $code=$LASTEXITCODE } catch { $output=@($_); $code=1 } finally { if($temporary){Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue} }; @($output | ForEach-Object {[string]$_}) | Set-Content -LiteralPath $log -Encoding UTF8; if($code -eq 0){Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue; Write-Host 'Регистрация аппаратного токена успешно завершена.' -ForegroundColor Green}else{$lines=@($output | ForEach-Object {([string]$_).Trim()} | Where-Object {$_ -and $_ -notmatch '^(At |CategoryInfo|FullyQualifiedErrorId|\\+ )'}); $errorText=if($lines.Count -gt 0){$lines[-1]}else{'Неизвестная ошибка'}; $errorText=(($errorText -replace '^(Exception|RuntimeException):\\s*','') -replace '\\s+',' ').Trim(); Write-Host ('Регистрация аппаратного токена не выполнена: '+$errorText+' Журнал: '+$log) -ForegroundColor Red}; exit $code\"",
      'set "PAM_EXIT_CODE=%ERRORLEVEL%"',
      "if not \"%PAM_INSTALLER_NONINTERACTIVE%\"==\"1\" powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -Command \"$log=Join-Path (Split-Path -Parent $env:PAM_ENROLLMENT_FILE) 'PAM-token-enrollment-last.log'; if($env:PAM_EXIT_CODE -eq '0'){$message='Регистрация аппаратного токена успешно завершена.'; $icon=64}else{$lines=@(Get-Content -LiteralPath $log -ErrorAction SilentlyContinue | ForEach-Object {$_.Trim()} | Where-Object {$_ -and $_ -notmatch '^(At |CategoryInfo|FullyQualifiedErrorId|\\+ |PowerShell transcript|\\*+$)'}); $detail=if($lines.Count -gt 0){$lines[-1]}else{'Неизвестная ошибка'}; $message='Регистрация аппаратного токена не выполнена: '+$detail+' Журнал: '+$log; $icon=16}; try{$shell=New-Object -ComObject WScript.Shell; [void]$shell.Popup($message,0,'Регистрация аппаратного токена',$icon)}catch{Write-Host $message; [void](Read-Host 'Нажмите Enter для закрытия')}\"",
      'start "" /b powershell.exe -NoLogo -NoProfile -WindowStyle Hidden -Command "Start-Sleep -Seconds 1; Remove-Item -LiteralPath $env:PAM_ENROLLMENT_FILE -Force -ErrorAction SilentlyContinue" >nul 2>nul',
      'exit /b %PAM_EXIT_CODE%',
      POWERSHELL_PAYLOAD_MARKER,
    ].join('\r\n');

    return `${launcher}\r\n${powerShell}`;
  }

  private resolveTemplatePath(): string {
    const configured = process.env.ENROLLMENT_SCRIPT_TEMPLATE_PATH?.trim();
    const candidates = [
      configured,
      resolve(process.cwd(), 'operations', 'enrollment-agent-rutoken.ps1'),
      resolve(
        process.cwd(),
        '..',
        'operations',
        'enrollment-agent-rutoken.ps1',
      ),
    ].filter((value): value is string => Boolean(value));
    const found = candidates.find((candidate) => existsSync(candidate));
    if (!found) {
      throw new InternalServerErrorException(
        'Шаблон одноразового скрипта регистрации не найден',
      );
    }
    return found;
  }

  private quote(value: string): string {
    return `'${value.replaceAll("'", "''")}'`;
  }
}
