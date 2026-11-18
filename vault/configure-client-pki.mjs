import {
  createDecipheriv,
  privateDecrypt,
} from 'node:crypto';
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { getVaultRuntimeConfiguration } from './runtime-config.mjs';

const projectRoot = resolve(import.meta.dirname, '..');
const vaultExecutable = resolve(import.meta.dirname, 'vault.exe');
const backendPrivateKeyPath = resolve(projectRoot, 'backend/certs/server-key.pem');
const bootstrapPath = resolve(import.meta.dirname, 'runtime/bootstrap.encrypted.json');
const rootCertificatePath = resolve(projectRoot, 'backend/certs/ca-cert.pem');
const rootPrivateKeyPath = resolve(projectRoot, 'backend/certs/ca-key.pem');
const rootSerialPath = resolve(projectRoot, 'backend/certs/ca-cert.srl');
const backendPolicyPath = resolve(import.meta.dirname, 'backend-read.hcl');
const opensslPath = 'C:\\Program Files\\Git\\usr\\bin\\openssl.exe';
const runtime = getVaultRuntimeConfiguration();

for (const path of [
  vaultExecutable,
  backendPrivateKeyPath,
  bootstrapPath,
  rootCertificatePath,
  rootPrivateKeyPath,
  backendPolicyPath,
  opensslPath,
]) {
  if (!existsSync(path)) throw new Error(`Required PKI file was not found: ${path}`);
}

function readBootstrap() {
  const envelope = JSON.parse(readFileSync(bootstrapPath, 'utf8'));
  const key = privateDecrypt(
    { key: readFileSync(backendPrivateKeyPath), oaepHash: 'sha256' },
    Buffer.from(envelope.wrappedKey, 'base64'),
  );
  const decipher = createDecipheriv(
    'aes-256-gcm',
    key,
    Buffer.from(envelope.initializationVector, 'base64'),
  );
  decipher.setAuthTag(Buffer.from(envelope.authenticationTag, 'base64'));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
    decipher.final(),
  ]);
  try {
    return JSON.parse(plaintext.toString('utf8'));
  } finally {
    key.fill(0);
    plaintext.fill(0);
  }
}

function run(executable, args, environment = {}, allowFailure = false) {
  const result = spawnSync(executable, args, {
    cwd: projectRoot,
    encoding: 'utf8',
    env: { ...process.env, ...environment },
  });
  if (result.status !== 0 && !allowFailure) {
    throw new Error(result.stderr.trim() || `${executable} exited with ${result.status}`);
  }
  return result;
}

function vault(args, rootToken, allowFailure = false) {
  return run(
    vaultExecutable,
    args,
    { ...runtime.clientEnvironment, VAULT_TOKEN: rootToken },
    allowFailure,
  );
}

const bootstrap = readBootstrap();
const rootToken = bootstrap.root_token;
if (typeof rootToken !== 'string' || !rootToken) {
  throw new Error('Vault bootstrap does not contain a usable root token');
}
const temporaryDirectory = mkdtempSync(resolve(tmpdir(), 'pam-vault-pki-'));

try {
  const mounts = JSON.parse(vault(['secrets', 'list', '-format=json'], rootToken).stdout);
  if (!mounts['pki_int/']) {
    vault(['secrets', 'enable', '-path=pki_int', 'pki'], rootToken);
  } else if (mounts['pki_int/'].type !== 'pki') {
    throw new Error('Vault path pki_int/ is occupied by a non-PKI secrets engine');
  }
  vault(['secrets', 'tune', '-max-lease-ttl=43800h', 'pki_int'], rootToken);

  const existingCa = vault(['read', '-field=certificate', 'pki_int/cert/ca'], rootToken, true);
  if (existingCa.status !== 0 || !existingCa.stdout.includes('BEGIN CERTIFICATE')) {
    const csrResult = vault(
      [
        'write', '-format=json', 'pki_int/intermediate/generate/internal',
        'common_name=Password Manager Vault Intermediate CA',
        'key_type=rsa', 'key_bits=4096', 'exclude_cn_from_sans=true',
      ],
      rootToken,
    );
    const csr = JSON.parse(csrResult.stdout).data?.csr;
    if (typeof csr !== 'string' || !csr.includes('CERTIFICATE REQUEST')) {
      throw new Error('Vault PKI did not return an intermediate CSR');
    }
    const csrPath = resolve(temporaryDirectory, 'intermediate.csr');
    const extensionPath = resolve(temporaryDirectory, 'intermediate.ext');
    const certificatePath = resolve(temporaryDirectory, 'intermediate.pem');
    const bundlePath = resolve(temporaryDirectory, 'intermediate-bundle.pem');
    writeFileSync(csrPath, csr, 'utf8');
    writeFileSync(
      extensionPath,
      [
        'basicConstraints=critical,CA:TRUE,pathlen:0',
        'keyUsage=critical,keyCertSign,cRLSign',
        'subjectKeyIdentifier=hash',
        'authorityKeyIdentifier=keyid,issuer',
        '',
      ].join('\n'),
      'utf8',
    );
    const serialArguments = existsSync(rootSerialPath)
      ? ['-CAserial', rootSerialPath]
      : ['-CAcreateserial'];
    run(opensslPath, [
      'x509', '-req', '-sha256', '-in', csrPath,
      '-CA', rootCertificatePath, '-CAkey', rootPrivateKeyPath,
      ...serialArguments, '-days', '1825', '-extfile', extensionPath,
      '-out', certificatePath,
    ]);
    writeFileSync(
      bundlePath,
      `${readFileSync(certificatePath, 'utf8').trim()}\n${readFileSync(rootCertificatePath, 'utf8').trim()}\n`,
      'utf8',
    );
    vault(
      ['write', 'pki_int/intermediate/set-signed', `certificate=@${bundlePath}`],
      rootToken,
    );
  }

  vault(
    [
      'write', 'pki_int/roles/pam-client',
      'allow_any_name=false',
      'allowed_domains=pam-token.corp.test',
      'allow_bare_domains=false',
      'allow_subdomains=true',
      'allowed_uri_sans=urn:pam:user:*',
      'enforce_hostnames=false',
      'require_cn=true',
      'use_csr_common_name=false',
      'use_csr_sans=false',
      'client_flag=true',
      'server_flag=false',
      'code_signing_flag=false',
      'email_protection_flag=false',
      'key_type=rsa',
      'key_bits=2048',
      // The first Rutoken adapter creates a legacy CAPI AT_KEYEXCHANGE key.
      // Schannel requires KeyEncipherment to be present alongside
      // DigitalSignature before it will use that key for TLS client auth.
      'key_usage=DigitalSignature,KeyEncipherment',
      'ext_key_usage=ClientAuth',
      'not_before_duration=5m',
      'max_ttl=19800h',
      'no_store=false',
    ],
    rootToken,
  );
  vault(
    [
      'write', 'pki_int/roles/pam-enrollment-station',
      'allow_any_name=false',
      'allowed_domains=pam-enrollment-station-*',
      'allow_glob_domains=true',
      'allow_bare_domains=true',
      'allow_subdomains=false',
      'enforce_hostnames=false',
      'require_cn=true',
      'use_csr_common_name=false',
      'use_csr_sans=false',
      'client_flag=true',
      'server_flag=false',
      'code_signing_flag=false',
      'email_protection_flag=false',
      'key_type=rsa',
      'key_bits=3072',
      'key_usage=DigitalSignature',
      'ext_key_usage=ClientAuth',
      'not_before_duration=5m',
      'max_ttl=19800h',
      'no_store=false',
    ],
    rootToken,
  );
  vault(
    [
      'write', 'pki_int/roles/pam-device',
      'allow_any_name=false',
      'allowed_domains=pam-device.corp.test',
      'allow_bare_domains=false',
      'allow_subdomains=true',
      'allowed_uri_sans=urn:pam:device:*',
      'enforce_hostnames=false',
      'require_cn=true',
      'use_csr_common_name=false',
      'use_csr_sans=false',
      'client_flag=true',
      'server_flag=false',
      'code_signing_flag=false',
      'email_protection_flag=false',
      'key_type=rsa',
      'key_bits=2048',
      'key_usage=DigitalSignature',
      'ext_key_usage=ClientAuth',
      'not_before_duration=5m',
      'max_ttl=19800h',
      'no_store=false',
    ],
    rootToken,
  );
  vault(
    [
      'write', 'pki_int/roles/pam-local-agent',
      'allow_any_name=false',
      'allowed_domains=localhost',
      'allow_bare_domains=true',
      'allow_subdomains=false',
      'allow_ip_sans=true',
      'enforce_hostnames=true',
      'require_cn=true',
      'use_csr_common_name=false',
      'use_csr_sans=false',
      'client_flag=false',
      'server_flag=true',
      'code_signing_flag=false',
      'email_protection_flag=false',
      'key_type=rsa',
      'key_bits=2048',
      'key_usage=DigitalSignature,KeyEncipherment',
      'ext_key_usage=ServerAuth',
      'not_before_duration=5m',
      'max_ttl=19800h',
      'no_store=false',
    ],
    rootToken,
  );
  vault(['policy', 'write', 'backend-read', backendPolicyPath], rootToken);
  process.stdout.write([
    'Vault Intermediate CA and constrained client/station roles are configured.',
    'The backend policy can sign validated CSR requests but cannot export the CA key.',
    'Restart the backend after refreshing its one-use AppRole SecretID.',
    '',
  ].join('\n'));
} finally {
  bootstrap.root_token = '';
  rmSync(temporaryDirectory, { recursive: true, force: true });
}
