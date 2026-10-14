import type { Response } from 'express';

import { AccessService } from './access.service';
import { PostgresResourceController } from './postgres-resource.controller';

describe('PostgresResourceController', () => {
  it('uses a per-response nonce so the protected page can load its UI', async () => {
    const accessService = {
      requirePostgresSession: jest.fn().mockResolvedValue({
        resourceCode: 'postgres-demo',
        databaseRole: 'pm_demo_reader',
        accessMode: 'read_only',
        canManageAccounts: false,
      }),
    };
    const headers = new Map<string, string>();
    let body = '';
    const response = {
      setHeader: jest.fn((name: string, value: string) => {
        headers.set(name, value);
      }),
      type: jest.fn().mockReturnThis(),
      send: jest.fn((value: string) => {
        body = value;
      }),
    } as unknown as Response;
    const controller = new PostgresResourceController(
      accessService as unknown as AccessService,
    );

    await controller.page(
      'petrov',
      'AA11',
      '11111111-1111-4111-8111-111111111111',
      '127.0.0.1',
      response,
    );

    const policy = headers.get('Content-Security-Policy') ?? '';
    const nonce = policy.match(/script-src 'nonce-([^']+)'/)?.[1];
    expect(nonce).toBeTruthy();
    expect(policy).toContain("connect-src 'self'");
    expect(body).toContain(`<script nonce="${nonce}">`);
    expect(body).toContain(`<style nonce="${nonce}">`);
    expect(body).toContain('PostgreSQL · SQL-консоль');
    expect(body).toContain('id="editor-card"');
    expect(body).toContain('id="splitter"');
    expect(body).toContain('id="result-card"');
    expect(body).toContain('selectionStart!==editor.selectionEnd');
    expect(body).toContain('Обозреватель');
    expect(body).toContain('id="refresh-objects"');
    expect(body).toContain('id="sidebar-splitter"');
    expect(body).toContain("treeBranch('Servers (1)'");
    expect(body).toContain("label:'Процедуры',kinds:['procedure']");
    expect(body).toContain("label:'Trigger Functions'");
    expect(body).toContain("await api('/objects')");
    expect(body).not.toContain('data-command=');
    expect(body).toContain('Ctrl + Enter');
    expect(body).not.toContain('Чтение и изменение');
    expect(body).not.toContain('Права определяет PostgreSQL');
    expect(headers.get('Cache-Control')).toBe('no-store');
  });

  it('routes SQL execution through the certificate-bound access service', async () => {
    const accessService = {
      executePostgresSql: jest.fn().mockResolvedValue({
        commands: ['SELECT'],
        results: [],
      }),
    };
    const controller = new PostgresResourceController(
      accessService as unknown as AccessService,
    );

    await controller.executeSql(
      'petrov',
      'AA11',
      '11111111-1111-4111-8111-111111111111',
      { sql: 'SELECT 1' },
      '127.0.0.1',
    );

    expect(accessService.executePostgresSql).toHaveBeenCalledWith(
      'petrov',
      'AA11',
      '11111111-1111-4111-8111-111111111111',
      'SELECT 1',
      '127.0.0.1',
    );
  });

  it('keeps account provisioning controls out of the SQL console', async () => {
    const accessService = {
      requirePostgresSession: jest.fn().mockResolvedValue({
        resourceCode: 'postgres-superuser-test',
        databaseRole: 'postgres',
        accessMode: 'read_write',
        canManageAccounts: true,
      }),
    };
    let body = '';
    const response = {
      setHeader: jest.fn(),
      type: jest.fn().mockReturnThis(),
      send: jest.fn((value: string) => {
        body = value;
      }),
    } as unknown as Response;
    const controller = new PostgresResourceController(
      accessService as unknown as AccessService,
    );

    await controller.page(
      'ivanov',
      'AA11',
      '11111111-1111-4111-8111-111111111111',
      '127.0.0.1',
      response,
    );

    expect(body).not.toContain('id="open-account"');
    expect(body).not.toContain('Создать учётную запись');
    expect(body).not.toContain('Только DQL');
    expect(body).not.toContain('generated-password');
  });
});
