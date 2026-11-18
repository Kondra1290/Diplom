import { DiagnosticsService } from './diagnostics.service';

describe('DiagnosticsService', () => {
  it('marks the summary degraded until an active resource is checked', async () => {
    const repository = { find: jest.fn().mockResolvedValue([]) };
    const dataSource = {
      query: jest.fn().mockResolvedValue([{ '?column?': 1 }]),
    };
    const resources = {
      listAll: jest.fn().mockResolvedValue([
        {
          code: 'reports',
          name: 'Отчёты',
          connectorType: 'http_basic',
          targetUrl: 'https://192.168.56.11:8443/reports/',
          active: true,
        },
      ]),
    };
    const ldap = { checkHealth: jest.fn().mockResolvedValue(undefined) };
    const opa = { checkHealth: jest.fn().mockResolvedValue(undefined) };
    const vault = { checkHealth: jest.fn().mockResolvedValue(undefined) };
    const config = { get: jest.fn().mockReturnValue(undefined) };
    const service = new DiagnosticsService(
      repository as never,
      dataSource as never,
      resources as never,
      ldap as never,
      opa as never,
      vault as never,
      {} as never,
      config as never,
    );

    const result = await service.summary();

    expect(result.status).toBe('DEGRADED');
    expect(result.resources[0]).toMatchObject({
      resourceCode: 'reports',
      status: 'UNKNOWN',
    });
    expect(result.resources[0]).not.toHaveProperty('targetUrl');
    expect(JSON.stringify(result)).not.toContain('192.168.56.11');
    expect(result.components).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: 'postgresql', status: 'HEALTHY' }),
        expect.objectContaining({ code: 'ldap', status: 'HEALTHY' }),
        expect.objectContaining({ code: 'opa', status: 'HEALTHY' }),
        expect.objectContaining({ code: 'vault', status: 'HEALTHY' }),
      ]),
    );
  });

  it('returns resources from volatile storage when migration 075 is missing', async () => {
    const missingTable = Object.assign(
      new Error('relation "resource_health_statuses" does not exist'),
      { code: '42P01' },
    );
    const repository = {
      find: jest.fn().mockRejectedValue(missingTable),
      findOneBy: jest.fn().mockRejectedValue(missingTable),
      create: jest.fn((value: unknown) => value),
      save: jest.fn().mockRejectedValue(missingTable),
    };
    const dataSource = {
      query: jest.fn().mockResolvedValue([{ '?column?': 1 }]),
    };
    const resources = {
      listAll: jest.fn().mockResolvedValue([
        {
          code: 'reports',
          name: 'Отчёты',
          connectorType: 'http_basic',
          targetUrl: 'https://192.168.56.11:8443/reports/',
          active: true,
        },
      ]),
    };
    const service = new DiagnosticsService(
      repository as never,
      dataSource as never,
      resources as never,
      { checkHealth: jest.fn().mockResolvedValue(undefined) } as never,
      { checkHealth: jest.fn().mockResolvedValue(undefined) } as never,
      { checkHealth: jest.fn().mockResolvedValue(undefined) } as never,
      { request: jest.fn().mockResolvedValue({ status: 200 }) } as never,
      { get: jest.fn().mockReturnValue(undefined) } as never,
    );

    const result = await service.summary(true);

    expect(result.resources).toEqual([
      expect.objectContaining({
        resourceCode: 'reports',
        status: 'HEALTHY',
      }),
    ]);
    expect(result.resources[0]).not.toHaveProperty('targetUrl');
    expect(JSON.stringify(result)).not.toContain('192.168.56.11');
    const storage = result.components.find(
      (component) => component.code === 'diagnostics-storage',
    );
    expect(storage).toMatchObject({ status: 'UNAVAILABLE' });
    expect(storage?.message).toContain('075-operational-diagnostics');
  });
});
