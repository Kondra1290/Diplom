import { readFileSync, writeFileSync } from 'node:fs';
import { sign, verify, X509Certificate } from 'node:crypto';

const [operation, manifestPath, keyOrCertificatePath, signaturePath] =
  process.argv.slice(2);

if (!operation || !manifestPath || !keyOrCertificatePath || !signaturePath) {
  throw new Error(
    'Usage: node backup-manifest-signature.mjs <sign|verify> <manifest> <key-or-certificate> <signature>',
  );
}

const manifest = readFileSync(manifestPath);

try {
  if (operation === 'sign') {
    const privateKey = readFileSync(keyOrCertificatePath);
    const signature = sign('sha256', manifest, privateKey);

    try {
      writeFileSync(signaturePath, signature);
    } finally {
      privateKey.fill(0);
      signature.fill(0);
    }
  } else if (operation === 'verify') {
    const certificate = new X509Certificate(readFileSync(keyOrCertificatePath));
    const signature = readFileSync(signaturePath);

    if (!verify('sha256', manifest, certificate.publicKey, signature)) {
      throw new Error('Backup manifest signature is invalid');
    }
  } else {
    throw new Error(`Unsupported operation: ${operation}`);
  }
} finally {
  manifest.fill(0);
}
