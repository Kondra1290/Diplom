import fs from 'node:fs';
import https from 'node:https';

const [method, apiUrl, pfxPath, pfxPassword, caPath, requestPath, bodyBase64 = ''] = process.argv.slice(2);

if (!method || !apiUrl || !pfxPath || !pfxPassword || !caPath || !requestPath) {
  console.error('Usage: node load-testing-users-api.mjs METHOD API_URL PFX PASSWORD CA PATH [BODY_BASE64]');
  process.exit(2);
}

let body;
if (bodyBase64) {
  body = Buffer.from(bodyBase64, 'base64').toString('utf8');
  JSON.parse(body);
}

const target = new URL(requestPath.replace(/^\/+/, ''), `${apiUrl.replace(/\/+$/, '')}/`);
const response = await new Promise((resolve, reject) => {
  const request = https.request(target, {
    method,
    pfx: fs.readFileSync(pfxPath),
    passphrase: pfxPassword,
    ca: fs.readFileSync(caPath),
    rejectUnauthorized: true,
    headers: body ? {
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(body),
    } : undefined,
  }, (incoming) => {
    const chunks = [];
    incoming.on('data', (chunk) => chunks.push(chunk));
    incoming.on('end', () => resolve({
      statusCode: incoming.statusCode ?? 0,
      statusMessage: incoming.statusMessage ?? '',
      text: Buffer.concat(chunks).toString('utf8'),
    }));
  });
  request.on('error', reject);
  if (body) request.write(body);
  request.end();
});

if (response.statusCode < 200 || response.statusCode >= 300) {
  let message = response.text || response.statusMessage;
  try {
    const payload = JSON.parse(response.text);
    message = Array.isArray(payload.message) ? payload.message.join(' ') : payload.message || message;
  } catch {
    // Preserve the response text when the API did not return JSON.
  }
  console.error(`PAM API ${method} ${requestPath} failed with HTTP ${response.statusCode}: ${message}`);
  process.exit(1);
}

if (response.text) process.stdout.write(response.text);
