import { existsSync, readFileSync } from 'node:fs';
import type { IncomingHttpHeaders } from 'node:http';
import https from 'node:https';
import { isAbsolute, resolve } from 'node:path';

interface ApiResponse<T = unknown> {
  statusCode: number;
  headers: IncomingHttpHeaders;
  body: T;
}

interface IdentityResponse {
  username: string;
  displayName: string;
  groups: string[];
  role: 'admin' | 'user';
}

interface ResourceResponse {
  code: string;
  name: string;
  description: string | null;
  allowedAction: string;
}

interface ResourceAdministrationSummary extends ResourceResponse {
  active: boolean;
  credentialReference: {
    id: string;
    label: string;
  };
}

interface AuditLogResponse {
  actorUsername: string;
}

interface ClientMaterial {
  cert: Buffer;
  key: Buffer;
}

const backendRoot = resolve(__dirname, '..');
const environmentPath = resolve(backendRoot, '.env');
const environmentSettings = Object.fromEntries(
  readFileSync(environmentPath, 'utf8')
    .split(/\r?\n/)
    .map((line) => line.match(/^\s*([^#=\s]+)\s*=\s*(.*)\s*$/))
    .filter((match): match is RegExpMatchArray => match !== null)
    .map((match) => [
      match[1],
      match[2].trim().replace(/^(['"])(.*)\1$/, '$2'),
    ]),
);

const port = Number(process.env.PORT ?? environmentSettings.PORT ?? 3000);
const configuredCaPath =
  process.env.HTTPS_CA_PATH ?? environmentSettings.HTTPS_CA_PATH;

if (!configuredCaPath) {
  throw new Error('HTTPS_CA_PATH is missing from backend/.env');
}

const resolveBackendPath = (path: string) =>
  isAbsolute(path) ? path : resolve(backendRoot, path);
const caPath = resolveBackendPath(configuredCaPath);
const requiredFiles = [
  caPath,
  resolveBackendPath('certs/ivanov-cert.pem'),
  resolveBackendPath('certs/ivanov-key.pem'),
  resolveBackendPath('certs/petrov-cert.pem'),
  resolveBackendPath('certs/petrov-key.pem'),
  resolveBackendPath('certs/admin1-cert.pem'),
  resolveBackendPath('certs/admin1-key.pem'),
];

for (const path of requiredFiles) {
  if (!existsSync(path)) {
    throw new Error(`Required e2e certificate material is missing: ${path}`);
  }
}

const ca = readFileSync(caPath);
const clients: Record<'ivanov' | 'petrov' | 'admin1', ClientMaterial> = {
  ivanov: {
    cert: readFileSync(resolveBackendPath('certs/ivanov-cert.pem')),
    key: readFileSync(resolveBackendPath('certs/ivanov-key.pem')),
  },
  petrov: {
    cert: readFileSync(resolveBackendPath('certs/petrov-cert.pem')),
    key: readFileSync(resolveBackendPath('certs/petrov-key.pem')),
  },
  admin1: {
    cert: readFileSync(resolveBackendPath('certs/admin1-cert.pem')),
    key: readFileSync(resolveBackendPath('certs/admin1-key.pem')),
  },
};

function apiRequest<T>(
  path: string,
  client?: ClientMaterial,
): Promise<ApiResponse<T>> {
  return new Promise((resolve, reject) => {
    const request = https.request(
      {
        hostname: 'localhost',
        port,
        path,
        method: 'GET',
        ca,
        ...client,
        rejectUnauthorized: true,
        timeout: 5000,
      },
      (response) => {
        let raw = '';
        response.setEncoding('utf8');
        response.on('data', (chunk: string) => {
          raw += chunk;
        });
        response.on('end', () => {
          const contentType = response.headers['content-type'] ?? '';
          const body: unknown =
            raw && contentType.includes('application/json')
              ? (JSON.parse(raw) as unknown)
              : raw;

          resolve({
            statusCode: response.statusCode ?? 0,
            headers: response.headers,
            body: body as T,
          });
        });
      },
    );

    request.once('timeout', () => {
      request.destroy(
        Object.assign(new Error('Request timed out'), { code: 'ETIMEDOUT' }),
      );
    });
    request.once('error', reject);
    request.end();
  });
}

describe('Password Manager mTLS API (e2e)', () => {
  jest.setTimeout(15_000);

  it('rejects a TLS client without a certificate', async () => {
    let tlsError: unknown;

    try {
      await apiRequest('/ldap/me');
    } catch (error: unknown) {
      tlsError = error;
    }

    expect(tlsError).toBeDefined();
    expect((tlsError as { code?: string }).code).toMatch(
      /ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED|ECONNRESET/,
    );
  });

  it('resolves the privileged resource user from the certificate CN', async () => {
    const response = await apiRequest<IdentityResponse>(
      '/ldap/me',
      clients.ivanov,
    );

    expect(response.statusCode).toBe(200);
    expect(response.headers['cache-control']).toContain('no-store');
    expect(response.body).toMatchObject({
      username: 'ivanov',
      role: 'admin',
    });
    expect(response.body.groups).toContain('privileged-resource-users');
  });

  it('returns only OPA-authorized resources to an ordinary user', async () => {
    const response = await apiRequest<ResourceResponse[]>(
      '/resources',
      clients.petrov,
    );

    expect(response.statusCode).toBe(200);
    expect(response.body.map((resource) => resource.code)).toEqual([
      'grafana',
      'postgres-demo',
      'test-app',
    ]);
  });

  it('denies the audit endpoint to an ordinary user', async () => {
    const response = await apiRequest('/audit?limit=1', clients.petrov);

    expect(response.statusCode).toBe(403);
  });

  it('does not expose operational integration-check routes', async () => {
    const opaResponse = await apiRequest(
      '/integration-check/opa',
      clients.ivanov,
    );
    const vaultResponse = await apiRequest(
      '/integration-check/vault',
      clients.ivanov,
    );

    expect(opaResponse.statusCode).toBe(404);
    expect(vaultResponse.statusCode).toBe(404);
  });

  it('allows only an administrator to inspect resource metadata', async () => {
    const administratorResponse = await apiRequest<
      ResourceAdministrationSummary[]
    >('/admin/resources', clients.admin1);
    const ordinaryUserResponse = await apiRequest(
      '/admin/resources',
      clients.petrov,
    );

    expect(administratorResponse.statusCode).toBe(200);
    const testApplication = administratorResponse.body.find(
      (resource) => resource.code === 'test-app',
    );
    expect(testApplication).toBeDefined();
    expect(typeof testApplication?.credentialReference.id).toBe('string');
    expect(testApplication?.credentialReference.id.length).toBeGreaterThan(0);
    expect(
      administratorResponse.body.every(
        (resource) => !('vaultMount' in resource) && !('vaultPath' in resource),
      ),
    ).toBe(true);
    expect(ordinaryUserResponse.statusCode).toBe(403);
  });

  it('filters and exports audit data for an administrator', async () => {
    const filtered = await apiRequest<AuditLogResponse[]>(
      '/audit?limit=10&offset=0&actorUsername=ivanov',
      clients.admin1,
    );
    const exported = await apiRequest<string>(
      '/audit/export?actorUsername=ivanov',
      clients.admin1,
    );

    expect(filtered.statusCode).toBe(200);
    expect(
      filtered.body.every((event) => event.actorUsername === 'ivanov'),
    ).toBe(true);
    expect(exported.statusCode).toBe(200);
    expect(exported.headers['content-type']).toContain('text/csv');
    expect(exported.body).toContain('actor_username');
  });
});
