import { ConfigService } from '@nestjs/config';
import { Client } from 'pg';

import { PostgresResourceConnectorService } from './postgres-resource-connector.service';
import { SensitiveCredential } from './sensitive-credential';
import { PostgresSessionState } from './target-session-state';

describe('PostgresResourceConnectorService SQL console', () => {
  let service: PostgresResourceConnectorService;

  beforeEach(() => {
    service = new PostgresResourceConnectorService({} as ConfigService);
  });

  it('allows an exact remote PostgreSQL target from the configured allowlist', () => {
    const config = {
      get: jest.fn((name: string, fallback: string) =>
        name === 'ACCESS_TARGET_ALLOWLIST' ? '192.168.56.11:5433' : fallback,
      ),
    } as unknown as ConfigService;
    const configuredService = new PostgresResourceConnectorService(config);

    expect(
      (
        configuredService as unknown as {
          parseTarget: (url: string) => unknown;
        }
      ).parseTarget('postgresql://192.168.56.11:5433/protected_resource_demo/'),
    ).toEqual({
      hostname: '192.168.56.11',
      port: 5433,
      database: 'protected_resource_demo',
    });
  });

  it('rejects the PAM database endpoint even if it is accidentally allowlisted', () => {
    const config = {
      get: jest.fn((name: string, fallback: string) => {
        if (name === 'ACCESS_TARGET_ALLOWLIST') {
          return '192.168.56.11:5432,192.168.56.11:5433';
        }
        if (name === 'PGHOST') return '192.168.56.11';
        if (name === 'PGPORT') return '5432';
        return fallback;
      }),
    } as unknown as ConfigService;
    const configuredService = new PostgresResourceConnectorService(config);

    expect(() =>
      (
        configuredService as unknown as {
          parseTarget: (url: string) => unknown;
        }
      ).parseTarget('postgresql://192.168.56.11:5432/protected_resource_demo/'),
    ).toThrow('PAM PostgreSQL endpoint');
  });

  it('rejects a remote PostgreSQL target outside the configured allowlist', () => {
    const config = {
      get: jest.fn((_name: string, fallback: string) => fallback),
    } as unknown as ConfigService;
    const configuredService = new PostgresResourceConnectorService(config);

    expect(() =>
      (
        configuredService as unknown as {
          parseTarget: (url: string) => unknown;
        }
      ).parseTarget('postgresql://192.168.56.99:5432/protected_resource_demo/'),
    ).toThrow('absent from ACCESS_TARGET_ALLOWLIST');
  });

  it('rejects a PostgreSQL credential that belongs to another PAM identity', async () => {
    const config = {
      get: jest.fn((name: string, fallback: string) =>
        name === 'ACCESS_TARGET_ALLOWLIST' ? '192.168.56.11:5433' : fallback,
      ),
    } as unknown as ConfigService;
    const configuredService = new PostgresResourceConnectorService(config);
    const credential = SensitiveCredential.consume({
      username: 'pm_demo_editor',
      password: 'secret-value',
    });

    await expect(
      configuredService.createSession(
        {
          code: 'corporate-postgres',
          connectorType: 'postgres_broker',
          targetUrl: 'postgresql://192.168.56.11:5433/protected_resource_demo',
        } as never,
        'petrov',
        [],
        credential,
      ),
    ).rejects.toThrow(
      'Персональная учётная запись PostgreSQL не соответствует пользователю PAM',
    );
    credential.dispose();
  });

  it('returns every command result, caps displayed rows, and normalizes values', async () => {
    const query = jest.fn().mockResolvedValue([
      {
        command: 'SELECT',
        rowCount: 1_001,
        fields: [
          { name: 'id', dataTypeID: 20 },
          { name: 'payload', dataTypeID: 17 },
        ],
        rows: Array.from({ length: 1_001 }, (_value, index) => ({
          id: BigInt(index + 1),
          payload: Buffer.from([index % 255]),
        })),
      },
      {
        command: 'UPDATE',
        rowCount: 2,
        fields: [],
        rows: [],
      },
    ]);
    const session = {
      kind: 'postgres-client',
      client: { query } as unknown as Client,
      databaseRole: 'pm_demo_editor',
      accessMode: 'read_write',
    } satisfies PostgresSessionState;

    const result = await service.executeSql(
      session,
      'SELECT * FROM demo.assets; UPDATE demo.assets SET status = status;',
    );

    expect(query).toHaveBeenCalledTimes(1);
    expect(result.commands).toEqual(['SELECT', 'UPDATE']);
    expect(result.mutating).toBe(true);
    expect(result.rowsAffected).toBe(1_003);
    expect(result.results[0].rows).toHaveLength(1_000);
    expect(result.results[0].truncated).toBe(true);
    expect(result.results[0].rows[0]).toEqual({ id: '1', payload: '\\x00' });
  });

  it('serializes requests that share one PostgreSQL session', async () => {
    let releaseFirst: (value: unknown) => void = () => undefined;
    const first = new Promise((resolve) => {
      releaseFirst = resolve;
    });
    const query = jest
      .fn()
      .mockImplementationOnce(() => first)
      .mockResolvedValueOnce({
        command: 'COMMIT',
        rowCount: null,
        fields: [],
        rows: [],
      });
    const session = {
      kind: 'postgres-client',
      client: { query } as unknown as Client,
      databaseRole: 'pm_demo_editor',
      accessMode: 'read_write',
    } satisfies PostgresSessionState;

    const firstExecution = service.executeSql(session, 'BEGIN');
    const secondExecution = service.executeSql(session, 'COMMIT');
    await Promise.resolve();
    expect(query).toHaveBeenCalledTimes(1);

    releaseFirst({
      command: 'BEGIN',
      rowCount: null,
      fields: [],
      rows: [],
    });
    await Promise.all([firstExecution, secondExecution]);
    expect(query).toHaveBeenCalledTimes(2);
  });

  it('rejects empty and oversized SQL before contacting PostgreSQL', async () => {
    const query = jest.fn();
    const session = {
      kind: 'postgres-client',
      client: { query } as unknown as Client,
      databaseRole: 'pm_demo_reader',
      accessMode: 'read_only',
    } satisfies PostgresSessionState;

    await expect(service.executeSql(session, '   ')).rejects.toThrow(
      'SQL query cannot be empty',
    );
    await expect(
      service.executeSql(session, 'x'.repeat(100_001)),
    ).rejects.toThrow('SQL query exceeds');
    expect(query).not.toHaveBeenCalled();
  });

  it('maps PostgreSQL permission errors to a safe forbidden response', async () => {
    const query = jest.fn().mockRejectedValue({
      code: '42501',
      message: 'permission denied for schema demo',
    });
    const session = {
      kind: 'postgres-client',
      client: { query } as unknown as Client,
      databaseRole: 'pm_demo_reader',
      accessMode: 'read_only',
    } satisfies PostgresSessionState;

    await expect(
      service.executeSql(session, 'CREATE TABLE demo.denied(id int)'),
    ).rejects.toMatchObject({ status: 403 });
  });

  it('returns connection metadata and objects for the pgAdmin-style tree', async () => {
    const query = jest.fn().mockResolvedValue({
      rows: [
        {
          kind: 'schema',
          schema_name: null,
          object_name: 'demo',
          parent_name: null,
          detail: null,
        },
        {
          kind: 'trigger_function',
          schema_name: 'demo',
          object_name: 'audit_asset',
          parent_name: null,
          detail: '',
        },
      ],
    });
    const session = {
      kind: 'postgres-client',
      client: { query } as unknown as Client,
      databaseRole: 'pm_demo_editor',
      accessMode: 'read_write',
      serverHost: '127.0.0.1',
      serverPort: 5432,
      databaseName: 'protected_resource_demo',
    } satisfies PostgresSessionState;

    await expect(service.listObjects(session)).resolves.toEqual({
      server: { host: '127.0.0.1', port: 5432 },
      database: 'protected_resource_demo',
      objects: [
        {
          kind: 'schema',
          schema: null,
          name: 'demo',
          parent: null,
          detail: null,
        },
        {
          kind: 'trigger_function',
          schema: 'demo',
          name: 'audit_asset',
          parent: null,
          detail: '',
        },
      ],
    });
    expect(query).toHaveBeenCalledWith(
      expect.stringContaining("THEN 'trigger_function'"),
    );
  });

  it('creates a query-only managed role through a PostgreSQL superuser session', async () => {
    const query = jest
      .fn()
      .mockResolvedValueOnce({ rows: [{ exists: false }] })
      .mockResolvedValue({ rows: [], rowCount: 0 });
    const session = {
      kind: 'postgres-client',
      client: { query } as unknown as Client,
      databaseRole: 'postgres',
      databaseName: 'protected_resource_demo',
      accessMode: 'read_write',
    } satisfies PostgresSessionState;

    await service.createManagedAccount(
      session,
      'pm_new_reader',
      'generated-password',
      'query_only',
    );

    expect(query).toHaveBeenCalledWith(
      expect.stringContaining('CREATE ROLE "pm_new_reader" LOGIN PASSWORD'),
    );
    expect(query).toHaveBeenCalledWith(
      'GRANT SELECT ON ALL TABLES IN SCHEMA "demo" TO "pm_new_reader"',
    );
    expect(query).toHaveBeenCalledWith(
      'ALTER ROLE "pm_new_reader" SET default_transaction_read_only = on',
    );
  });

  it('creates a personal login with CONNECT only and no schema grants', async () => {
    const query = jest
      .fn()
      .mockResolvedValueOnce({ rows: [{ exists: false }] })
      .mockResolvedValue({ rows: [], rowCount: 0 });
    const session = {
      kind: 'postgres-client',
      client: { query } as unknown as Client,
      databaseRole: 'postgres',
      databaseName: 'protected_resource_demo',
      accessMode: 'read_write',
    } satisfies PostgresSessionState;

    await service.createManagedAccount(
      session,
      'sidorov',
      'generated-password',
      'connect_only',
    );

    expect(query).toHaveBeenCalledWith(
      expect.stringContaining('CREATE ROLE "sidorov" LOGIN PASSWORD'),
    );
    expect(query).toHaveBeenCalledWith(
      'GRANT CONNECT ON DATABASE "protected_resource_demo" TO "sidorov"',
    );
    expect(query).toHaveBeenCalledWith(
      'ALTER ROLE "sidorov" SET default_transaction_read_only = on',
    );
    expect(query).not.toHaveBeenCalledWith(
      'GRANT USAGE ON SCHEMA "demo" TO "sidorov"',
    );
  });

  it('does not allow a non-superuser PostgreSQL session to create roles', async () => {
    const query = jest.fn();
    const session = {
      kind: 'postgres-client',
      client: { query } as unknown as Client,
      databaseRole: 'pm_demo_editor',
      databaseName: 'protected_resource_demo',
      accessMode: 'read_write',
    } satisfies PostgresSessionState;

    await expect(
      service.createManagedAccount(
        session,
        'pm_forbidden',
        'generated-password',
        'developer',
      ),
    ).rejects.toMatchObject({ status: 403 });
    expect(query).not.toHaveBeenCalled();
  });
});
