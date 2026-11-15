import { createReadStream, existsSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:https';
import { extname, join, normalize, resolve } from 'node:path';

import { stripSensitiveQueryParameters } from './http-security.mjs';

const projectRoot = resolve(import.meta.dirname, '..');
const distRoot = resolve(projectRoot, 'frontend/dist');
const keyPath = resolve(projectRoot, 'backend/certs/server-key.pem');
const certPath = resolve(projectRoot, 'backend/certs/server-cert.pem');
const host = process.env.FRONTEND_HOST?.trim() || '::';
const port = 5173;
const displayHost = host.includes(':') ? `[${host}]` : host;
const tls12AeadCiphers = [
  'ECDHE-RSA-AES256-GCM-SHA384',
  'ECDHE-RSA-AES128-GCM-SHA256',
  'ECDHE-RSA-CHACHA20-POLY1305',
].join(':');

for (const required of [distRoot, keyPath, certPath, join(distRoot, 'index.html')]) {
  if (!existsSync(required)) throw new Error(`Production frontend file is missing: ${required}`);
}

const contentTypes = new Map([
  ['.html', 'text/html; charset=utf-8'],
  ['.js', 'text/javascript; charset=utf-8'],
  ['.css', 'text/css; charset=utf-8'],
  ['.json', 'application/json; charset=utf-8'],
  ['.svg', 'image/svg+xml'],
  ['.png', 'image/png'],
  ['.ico', 'image/x-icon'],
  ['.woff2', 'font/woff2'],
]);

function securityHeaders(response) {
  response.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  response.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'; img-src 'self' data:; script-src 'self'; style-src 'self'; connect-src 'self' https://localhost:3000 https://127.0.0.1:3000",
  );
  response.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  response.setHeader('Referrer-Policy', 'no-referrer');
  response.setHeader('Strict-Transport-Security', 'max-age=31536000');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('X-Frame-Options', 'DENY');
}

const server = createServer(
  {
    key: readFileSync(keyPath),
    cert: readFileSync(certPath),
    minVersion: 'TLSv1.2',
    ciphers: tls12AeadCiphers,
    honorCipherOrder: true,
  },
  (request, response) => {
    securityHeaders(response);
    if (!['GET', 'HEAD'].includes(request.method ?? '')) {
      response.writeHead(405, { Allow: 'GET, HEAD' });
      response.end();
      return;
    }

    const requestUrl = new URL(
      request.url ?? '/',
      `https://${displayHost}:${port}`,
    );
    const cleanLocation = stripSensitiveQueryParameters(
      requestUrl.href,
      `https://${displayHost}:${port}`,
    );
    if (cleanLocation) {
      response.writeHead(303, { Location: cleanLocation });
      response.end();
      return;
    }

    const pathname = requestUrl.pathname;
    const relative = normalize(decodeURIComponent(pathname)).replace(/^([/\\])+/, '');
    let filePath = resolve(distRoot, relative || 'index.html');
    if (!filePath.startsWith(`${distRoot}\\`) && filePath !== distRoot) {
      response.writeHead(400);
      response.end();
      return;
    }
    if (!existsSync(filePath) || !statSync(filePath).isFile()) {
      filePath = join(distRoot, 'index.html');
    }

    response.setHeader('Content-Type', contentTypes.get(extname(filePath)) ?? 'application/octet-stream');
    response.writeHead(200);
    if (request.method === 'HEAD') {
      response.end();
      return;
    }
    createReadStream(filePath).pipe(response);
  },
);

server.listen({ port, host, ipv6Only: false }, () => {
  process.stdout.write(
    `Production frontend is listening on https://${displayHost}:${port}\n`,
  );
});
