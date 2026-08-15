import { readFileSync } from 'node:fs';
import tls from 'node:tls';

const [uriValue, caPath, serverName] = process.argv.slice(2);

if (!uriValue || !caPath || !serverName) {
  console.error('Usage: node check-ldaps.mjs <ldaps-url> <ca-path> <server-name>');
  process.exit(2);
}

const uri = new URL(uriValue);

if (uri.protocol !== 'ldaps:') {
  console.error(`Expected an ldaps:// URL, received ${uri.protocol}`);
  process.exit(2);
}

const socket = tls.connect({
  host: uri.hostname,
  port: Number(uri.port || 636),
  servername: serverName,
  ca: readFileSync(caPath),
  rejectUnauthorized: true,
  minVersion: 'TLSv1.2',
  timeout: 5000,
});

socket.once('secureConnect', () => {
  if (!socket.authorized) {
    console.error(socket.authorizationError || 'LDAPS certificate was rejected');
    socket.destroy();
    process.exitCode = 1;
    return;
  }

  socket.end();
});

socket.once('timeout', () => {
  console.error('LDAPS connection timed out');
  socket.destroy();
  process.exitCode = 1;
});

socket.once('error', (error) => {
  console.error(error.message);
  process.exitCode = 1;
});
