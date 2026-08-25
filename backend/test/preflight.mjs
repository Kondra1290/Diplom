import { readFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import process from 'node:process';
import tls from 'node:tls';

import pg from 'pg';

import { createPostgresClientConfig } from '../scripts/postgres-client-config.mjs';

process.loadEnvFile('.env');

function checkTcp(name, host, port) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    const finish = (available, errorCode) => {
      socket.destroy();
      resolve({ name, available, errorCode });
    };

    socket.setTimeout(5000);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false, 'ETIMEDOUT'));
    socket.once('error', (error) => finish(false, error.code));
  });
}

function checkTls(name, url, options = {}) {
  return new Promise((resolve) => {
    const socket = tls.connect({
      host: url.hostname,
      port: Number(url.port || 636),
      servername: options.servername ?? url.hostname,
      ca: options.ca,
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
      timeout: 5000,
    });
    const finish = (available, errorCode) => {
      socket.destroy();
      resolve({ name, available, ...(errorCode ? { errorCode } : {}) });
    };

    socket.once('secureConnect', () =>
      finish(socket.authorized, socket.authorizationError),
    );
    socket.once('timeout', () => finish(false, 'ETIMEDOUT'));
    socket.once('error', (error) => finish(false, error.code ?? error.message));
  });
}

function checkHttp(name, url, options = {}, requiredHeaders = {}) {
  return new Promise((resolve) => {
    const transport = url.protocol === 'https:' ? https : http;
    const request = transport.get(
      url,
      {
        ...options,
        timeout: 5000,
      },
      (response) => {
        const missingHeaders = Object.entries(requiredHeaders)
          .filter(
            ([header, expectedValue]) =>
              !response.headers[header]?.includes(expectedValue),
          )
          .map(([header]) => header);

        response.resume();
        resolve({
          name,
          available:
            response.statusCode >= 200 &&
            response.statusCode < 300 &&
            missingHeaders.length === 0,
          status: response.statusCode,
          ...(missingHeaders.length > 0 ? { missingHeaders } : {}),
        });
      },
    );

    request.once('timeout', () => {
      request.destroy(
        Object.assign(new Error('Request timed out'), { code: 'ETIMEDOUT' }),
      );
    });
    request.once('error', (error) => {
      resolve({ name, available: false, errorCode: error.code });
    });
  });
}

const ldapUrl = new URL(process.env.LDAP_URL);
const vaultUrl = new URL('/v1/sys/health', process.env.VAULT_ADDR);
const backendPort = Number(process.env.PORT ?? 3000);
const frontendUrl = new URL(
  process.env.FRONTEND_ORIGINS?.split(',')[0]?.trim() ??
    'https://localhost:5173',
);
const targetMtls = {
  ca: readFileSync(process.env.ACCESS_TARGET_CA_PATH),
  cert: readFileSync(process.env.ACCESS_TARGET_CLIENT_CERT_PATH),
  key: readFileSync(process.env.ACCESS_TARGET_CLIENT_KEY_PATH),
  rejectUnauthorized: true,
  minVersion: 'TLSv1.2',
};
const opaMtls = {
  ca: readFileSync(process.env.OPA_CA_PATH),
  cert: readFileSync(process.env.OPA_CLIENT_CERT_PATH),
  key: readFileSync(process.env.OPA_CLIENT_KEY_PATH),
  rejectUnauthorized: true,
  minVersion: 'TLSv1.2',
};
const checks = await Promise.all([
  checkTls('OpenLDAP', ldapUrl, {
    ca: readFileSync(process.env.LDAP_CA_PATH),
    servername: process.env.LDAP_TLS_SERVER_NAME,
  }),
  checkTcp('Backend', 'localhost', backendPort),
  checkHttp('OPA', new URL('/health', process.env.OPA_URL), opaMtls),
  checkHttp('Vault', vaultUrl, {
    ca: readFileSync(process.env.VAULT_CA_PATH),
    rejectUnauthorized: true,
  }),
  checkHttp(
    'Brokered demo resource',
    new URL('https://192.168.56.11:8443/health/demo'),
    targetMtls,
    {
      'x-credential-rotation': 'supported',
      'x-credential-dependency-adapter':
        'demo_resource_password_consumer',
    },
  ),
  checkHttp(
    'Grafana',
    new URL('https://192.168.56.11:8443/health/grafana'),
    targetMtls,
  ),
  checkHttp(
    'Frontend',
    frontendUrl,
    frontendUrl.protocol === 'https:'
      ? {
          ca: readFileSync(process.env.HTTPS_CA_PATH),
          rejectUnauthorized: true,
        }
      : {},
    {
      'cache-control': 'no-store',
      'content-security-policy': "default-src 'self'",
      'strict-transport-security': 'max-age=31536000',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
    },
  ),
]);

const { Client } = pg;
const database = new Client(createPostgresClientConfig());

try {
  await database.connect();
  await database.query('SELECT 1');
  checks.push({ name: 'PostgreSQL', available: true });
} catch (error) {
  checks.push({
    name: 'PostgreSQL',
    available: false,
    errorCode: error.code,
  });
} finally {
  await database.end().catch(() => undefined);
}

const unavailable = checks.filter((check) => !check.available);

console.log(JSON.stringify({ checks }, null, 2));

if (unavailable.length > 0) {
  throw new Error(
    `Required services are unavailable: ${unavailable.map((check) => check.name).join(', ')}`,
  );
}
