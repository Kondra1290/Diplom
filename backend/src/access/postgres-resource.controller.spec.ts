import type { Response } from 'express';

import { AccessService } from './access.service';
import { PostgresResourceController } from './postgres-resource.controller';

describe('PostgresResourceController', () => {
  it('uses a per-response nonce so the protected page can load its UI', async () => {
    const accessService = {
      requirePostgresSession: jest.fn().mockResolvedValue(undefined),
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
    expect(headers.get('Cache-Control')).toBe('no-store');
  });
});
