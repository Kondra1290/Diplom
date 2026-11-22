import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const agentSource = readFileSync(
  new URL('./trusted-workstation-agent.ps1', import.meta.url),
  'utf8',
);
const tokenHelperSource = readFileSync(
  new URL('./trusted-workstation-token-auth.ps1', import.meta.url),
  'utf8',
);
const enrollmentSource = readFileSync(
  new URL('./Enroll-TrustedWorkstation.ps1', import.meta.url),
  'utf8',
);
const tokenEnrollmentSource = readFileSync(
  new URL('./enrollment-agent-rutoken.ps1', import.meta.url),
  'utf8',
);
const tokenSetupSource = readFileSync(
  new URL('./token-setup-helper.ps1', import.meta.url),
  'utf8',
);
const agentInstallerSource = readFileSync(
  new URL('./install-trusted-workstation-agent.ps1', import.meta.url),
  'utf8',
);

test('adds HSTS to every local agent HTTP response', () => {
  const responseWriter = agentSource.match(
    /function Write-HttpResponse\b[\s\S]*?(?=\r?\nfunction\s)/,
  );

  assert.ok(responseWriter, 'Write-HttpResponse function was not found');
  assert.match(
    responseWriter[0],
    /'Strict-Transport-Security'\s*=\s*'max-age=31536000'/,
  );
  assert.match(agentSource, /tokenPresenceProtocol.*pnp-rotation-v1/);
});

test('monitors the physical token without repeating private-key operations', () => {
  assert.match(tokenHelperSource, /function Invoke-TokenPresenceHeartbeat\b/);
  assert.match(tokenHelperSource, /function Get-PresentRutokenDeviceIds\b/);
  assert.match(tokenHelperSource, /VID_0A89/);
  assert.match(tokenHelperSource, /\$request\.KeepAlive\s*=\s*\$false/);
  assert.match(tokenHelperSource, /\$statusCode -lt 200 -or \$statusCode -ge 300/);
  assert.doesNotMatch(tokenHelperSource, /StatusCode -ne 200/);
  assert.doesNotMatch(tokenHelperSource, /\.SignData\(/);
  assert.doesNotMatch(tokenHelperSource, /&signature=/);
  assert.doesNotMatch(
    tokenHelperSource.match(
      /function Invoke-TokenPresenceHeartbeat\b[\s\S]*?(?=\r?\nfunction\s)/,
    )?.[0] ?? '',
    /ClientCertificates/,
  );
  assert.match(tokenHelperSource, /while \(\[DateTimeOffset\]::UtcNow -lt \$expiresAt\)/);
  assert.match(tokenHelperSource, /\$missingDeviceIds\.Count -gt 0/);
  assert.match(tokenHelperSource, /\$consecutiveAbsenceChecks -ge 3/);
  assert.match(tokenHelperSource, /hardware-token-presence\.log/);
});

test('labels hardware tokens and explains setup on a new Windows profile', () => {
  assert.match(agentSource, /function Test-RutokenPresent\b/);
  assert.match(agentSource, /VID_0A89/);
  assert.match(agentSource, /AuthenticationType = if \(\$isHardwareToken\)/);
  assert.match(agentSource, /Аппаратный токен Rutoken/);
  assert.match(agentSource, /Программный сертификат с ключом в TPM/);
  assert.match(agentSource, /token-setup-helper\.ps1/);
  assert.match(agentSource, /Rutoken подключён, но его сертификат не установлен/);
  assert.match(agentInstallerSource, /token-setup-helper\.ps1/);
});

test('does not start the legacy curl heartbeat after hardware login', () => {
  const hardwareLogin = agentSource.match(
    /function Invoke-InteractiveHardwareUserMtls\b[\s\S]*?(?=\r?\nfunction\s)/,
  );

  assert.ok(hardwareLogin, 'Invoke-InteractiveHardwareUserMtls was not found');
  assert.match(
    hardwareLogin[0],
    /\$payload\.PSObject\.Properties\.Remove\('presenceToken'\)/,
  );
  assert.doesNotMatch(hardwareLogin[0], /WaitForExit\(50000\)/);
  assert.doesNotMatch(agentSource, /function Invoke-TokenPresence\b/);
  assert.doesNotMatch(agentSource, /activePresenceSessions/);
});

test('handles incompatible Get-Tpm output without strict property access', () => {
  assert.match(enrollmentSource, /function Assert-ReadyTpm\b/);
  assert.match(
    enrollmentSource,
    /\.PSObject\.Properties\['TpmPresent'\]/,
  );
  assert.match(
    enrollmentSource,
    /Microsoft Platform Crypto Provider/,
  );
  assert.doesNotMatch(enrollmentSource, /\$tpm\.TpmPresent/);
  assert.doesNotMatch(enrollmentSource, /\$tpm\.TpmReady/);
  assert.match(enrollmentSource, /local-agent-health\.json/);
  assert.match(enrollmentSource, /trusted-workstation-enrollment-last\.log/);
  assert.match(enrollmentSource, /Start-Transcript/);
  assert.match(enrollmentSource, /--ssl-revoke-best-effort/);
  assert.match(enrollmentSource, /--connect-timeout' '1' '--max-time' '2'/);
  assert.doesNotMatch(
    enrollmentSource,
    /Invoke-RestMethod -Uri 'https:\/\/localhost:3546\/health'/,
  );
});

test('discovers token containers without opening a blocking CSP dialog', () => {
  assert.match(tokenSetupSource, /class PamSilentCspEnumerator/);
  assert.match(tokenSetupSource, /class PamRsaSubjectPublicKeyInfo/);
  assert.doesNotMatch(tokenSetupSource, /требуется PowerShell 7/);
  assert.match(tokenSetupSource, /trusted-workstation-agent\.json/);
  assert.match(tokenSetupSource, /enrollmentAgentUrl/);
  assert.match(tokenSetupSource, /deviceMtlsUrl/);
  assert.match(enrollmentSource, /enrollmentAgentUrl/);
  assert.match(tokenSetupSource, /VerifyContext \| Silent/);
  assert.doesNotMatch(
    tokenSetupSource,
    /certutil\.exe -user -key -csp \$ProviderName/,
  );
  assert.match(tokenSetupSource, /\[switch\]\$NoPrompt/);
  assert.match(
    tokenSetupSource,
    /CspProviderFlags\]::NoPrompt/,
  );
  assert.match(
    tokenSetupSource,
    /Open-HardwareContainer -Name \$candidateName -NoPrompt/,
  );
  assert.match(
    tokenSetupSource,
    /\$hardwareKey = Open-HardwareContainer -Name \$ContainerId/,
  );
  assert.match(
    tokenEnrollmentSource,
    /class PamEnrollmentSilentCspEnumerator/,
  );
  assert.doesNotMatch(
    tokenEnrollmentSource,
    /certutil\.exe -user -key -csp \$ProviderName/,
  );
  assert.match(
    tokenEnrollmentSource,
    /Remove-Item -LiteralPath \$temporaryDirectory -Recurse -Force -ErrorAction SilentlyContinue/,
  );
  assert.match(tokenEnrollmentSource, /\$script:runtimeEnrollmentSecret/);
  assert.doesNotMatch(tokenEnrollmentSource, /\$script:enrollmentSecret/);
  assert.doesNotMatch(
    tokenEnrollmentSource,
    /\$script:runtimeEnrollmentSecret\s*=\s*\$null/,
  );
});
