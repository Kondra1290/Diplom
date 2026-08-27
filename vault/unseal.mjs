import {
  createDecipheriv,
  privateDecrypt,
} from 'node:crypto'
import { readFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import { getVaultRuntimeConfiguration } from './runtime-config.mjs'

const root = resolve(import.meta.dirname, '..')
const vaultExecutable = resolve(import.meta.dirname, 'vault.exe')
const vaultRuntime = getVaultRuntimeConfiguration()
const privateKeyPath = resolve(root, 'backend/certs/server-key.pem')
const bootstrapPath = resolve(
  import.meta.dirname,
  'runtime/bootstrap.encrypted.json',
)

const envelope = JSON.parse(readFileSync(bootstrapPath, 'utf8'))

if (
  envelope.version !== 1 ||
  envelope.algorithm !== 'aes-256-gcm+rsa-oaep-sha256'
) {
  throw new Error('Unsupported Vault bootstrap envelope')
}

const encryptionKey = privateDecrypt(
  {
    key: readFileSync(privateKeyPath),
    oaepHash: 'sha256',
  },
  Buffer.from(envelope.wrappedKey, 'base64'),
)
const decipher = createDecipheriv(
  'aes-256-gcm',
  encryptionKey,
  Buffer.from(envelope.initializationVector, 'base64'),
)
decipher.setAuthTag(Buffer.from(envelope.authenticationTag, 'base64'))
const bootstrapJson = Buffer.concat([
  decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
  decipher.final(),
]).toString('utf8')
const bootstrap = JSON.parse(bootstrapJson)

const result = spawnSync(
  vaultExecutable,
  ['operator', 'unseal', bootstrap.unseal_keys_b64[0]],
  {
    cwd: root,
    encoding: 'utf8',
    env: {
      ...process.env,
      ...vaultRuntime.clientEnvironment,
    },
  },
)

if (result.status !== 0) {
  throw new Error(result.stderr.trim() || `Vault exited with ${result.status}`)
}

process.stdout.write('Vault unsealed.\n')
