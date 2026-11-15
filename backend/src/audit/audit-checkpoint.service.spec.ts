/* eslint-disable @typescript-eslint/no-unsafe-argument, @typescript-eslint/no-unsafe-assignment, @typescript-eslint/no-unsafe-member-access, @typescript-eslint/no-unsafe-return, @typescript-eslint/require-await */
import { HttpService } from '@nestjs/axios';
import { ServiceUnavailableException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test, TestingModule } from '@nestjs/testing';
import { randomUUID } from 'node:crypto';
import { DataSource, EntityManager } from 'typeorm';
import { of, throwError } from 'rxjs';

import { VaultService } from '../integrations/vault.service';
import { AuditCheckpointDeliveryState } from './audit-checkpoint-state.entity';
import { AuditCheckpointService } from './audit-checkpoint.service';
import { NotificationOutbox, SecurityAlert } from './security-alert.entity';

jest.mock('node:fs', () => ({
  existsSync: jest.fn(() => true),
  readFileSync: jest.fn(() => Buffer.from('test')),
}));

jest.mock('node:https', () => ({
  Agent: jest.fn().mockImplementation(() => ({ destroy: jest.fn() })),
}));

describe('AuditCheckpointService', () => {
  const chainId = '071e96bf-542e-4b25-99b8-a8e9ca2c234e';
  let service: AuditCheckpointService;
  let dataSource: {
    query: jest.Mock;
    transaction: jest.Mock;
  };
  let httpService: { post: jest.Mock };
  let vaultService: { signAuditCheckpoint: jest.Mock };
  let state: AuditCheckpointDeliveryState;
  let alerts: SecurityAlert[];
  let outbox: NotificationOutbox[];

  afterEach(() => service?.onModuleDestroy());

  it('is safely disabled until a receiver is configured', async () => {
    await createService({ enabled: false });

    expect(service.status()).toEqual({
      enabled: false,
      lastEventId: null,
      lastAttemptAt: null,
      lastDeliveredAt: null,
      nextAttemptAt: null,
      consecutiveFailures: 0,
      alertOpen: false,
      lastError: null,
    });
    await expect(service.createAndSend(true)).rejects.toBeInstanceOf(
      ServiceUnavailableException,
    );
  });

  it('sends protocol v2 with identity and bounded redirect-free HTTP', async () => {
    await createService();
    dataSource.query.mockResolvedValue([chainHead('42')]);
    vaultService.signAuditCheckpoint.mockResolvedValue({
      signature: 'vault:v3:test',
      keyVersion: 3,
    });
    httpService.post.mockReturnValue(of({ status: 201 }));

    const result = await service.createAndSend(true);

    expect(vaultService.signAuditCheckpoint).toHaveBeenCalledWith(
      expect.any(Buffer),
      'pam-audit-checkpoint',
      'transit',
    );
    expect(httpService.post).toHaveBeenCalledWith(
      'https://audit-receiver.test:9443/v1/checkpoints',
      {
        payload: expect.objectContaining({
          checkpointVersion: 2,
          systemId: 'password-manager',
          environmentId: 'diplom-demo',
          chainId,
          lastEventId: '42',
          hashSchemaVersion: 3,
        }),
        signature: 'vault:v3:test',
        keyVersion: 3,
      },
      expect.objectContaining({
        maxRedirects: 0,
        timeout: 5_000,
        maxBodyLength: 16 * 1024,
        maxContentLength: 16 * 1024,
      }),
    );
    expect(result.lastEventId).toBe('42');
    expect(result.consecutiveFailures).toBe(0);
    expect(state.confirmedEventId).toBe('42');
  });

  it('does not resend an already confirmed head on a scheduled attempt', async () => {
    await createService({ confirmedEventId: '50' });
    dataSource.query.mockResolvedValue([chainHead('50')]);

    await service.createAndSend(false);

    expect(vaultService.signAuditCheckpoint).not.toHaveBeenCalled();
    expect(httpService.post).not.toHaveBeenCalled();
    expect(state.lastSuccessAt).toBeNull();
    expect(state.lastAttemptAt).toBeInstanceOf(Date);
  });

  it('deduplicates a delivery alert and resolves it after recovery', async () => {
    const oldFailure = new Date(Date.now() - 61_000);
    await createService({
      consecutiveFailures: 1,
      firstFailureAt: oldFailure,
      webhookEnabled: true,
    });
    dataSource.query.mockResolvedValue([chainHead('60')]);
    vaultService.signAuditCheckpoint.mockResolvedValue({
      signature: 'vault:v1:test',
      keyVersion: 1,
    });
    httpService.post.mockReturnValueOnce(
      throwError(() => new Error('receiver timeout')),
    );

    await expect(service.createAndSend(true)).rejects.toBeInstanceOf(
      ServiceUnavailableException,
    );
    expect(alerts).toHaveLength(1);
    expect(outbox).toHaveLength(1);
    expect(state.activeAlertId).toBe(alerts[0].id);

    httpService.post.mockReturnValueOnce(
      throwError(() => new Error('receiver still unavailable')),
    );
    await expect(service.createAndSend(true)).rejects.toBeInstanceOf(
      ServiceUnavailableException,
    );
    expect(alerts).toHaveLength(1);
    expect(alerts[0].occurrenceCount).toBe(2);
    expect(outbox).toHaveLength(1);

    httpService.post.mockReturnValueOnce(of({ status: 200 }));
    await service.createAndSend(true);
    expect(alerts[0].status).toBe('RESOLVED');
    expect(state.activeAlertId).toBeNull();
    expect(outbox).toHaveLength(2);
  });

  async function createService(
    options: {
      enabled?: boolean;
      confirmedEventId?: string | null;
      consecutiveFailures?: number;
      firstFailureAt?: Date | null;
      webhookEnabled?: boolean;
    } = {},
  ): Promise<void> {
    state = Object.assign(new AuditCheckpointDeliveryState(), {
      id: 1,
      lastAttemptAt: null,
      lastSuccessAt: null,
      confirmedEventId: options.confirmedEventId ?? null,
      consecutiveFailures: options.consecutiveFailures ?? 0,
      firstFailureAt: options.firstFailureAt ?? null,
      nextAttemptAt: null,
      lastError: null,
      activeAlertId: null,
      updatedAt: new Date(),
    });
    alerts = [];
    outbox = [];

    const manager = createManager();
    dataSource = {
      query: jest.fn(),
      transaction: jest.fn(async (callback) =>
        (callback as (manager: EntityManager) => Promise<unknown>)(manager),
      ),
    };
    httpService = { post: jest.fn() };
    vaultService = { signAuditCheckpoint: jest.fn() };
    const enabled = options.enabled ?? true;
    const settings: Record<string, string> = {
      AUDIT_CHECKPOINT_ENABLED: String(enabled),
      AUDIT_CHECKPOINT_URL: 'https://audit-receiver.test:9443/v1/checkpoints',
      AUDIT_CHECKPOINT_SYSTEM_ID: 'password-manager',
      AUDIT_CHECKPOINT_ENVIRONMENT_ID: 'diplom-demo',
      AUDIT_CHECKPOINT_CHAIN_ID: chainId,
      AUDIT_CHECKPOINT_CA_PATH: 'ca.pem',
      AUDIT_CHECKPOINT_CERT_PATH: 'client.pem',
      AUDIT_CHECKPOINT_KEY_PATH: 'client-key.pem',
      AUDIT_CHECKPOINT_ALERT_AFTER_SECONDS: '60',
      SECURITY_ALERT_WEBHOOK_URL: options.webhookEnabled
        ? 'https://alerts.test/events'
        : '',
    };
    const configService = {
      get: jest.fn((name: string, fallback?: string) =>
        settings[name] === undefined ? fallback : settings[name],
      ),
      getOrThrow: jest.fn((name: string) => {
        const value = settings[name];
        if (!value) throw new Error(`${name} is missing`);
        return value;
      }),
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AuditCheckpointService,
        { provide: DataSource, useValue: dataSource },
        { provide: VaultService, useValue: vaultService },
        { provide: HttpService, useValue: httpService },
        { provide: ConfigService, useValue: configService },
      ],
    }).compile();

    service = module.get(AuditCheckpointService);
    if (enabled) {
      await service.onModuleInit();
      service.onModuleDestroy();
    }
  }

  function createManager(): EntityManager {
    const stateRepository = {
      findOneBy: jest.fn(async () => state),
      findOne: jest.fn(async () => state),
      create: jest.fn((value) =>
        Object.assign(new AuditCheckpointDeliveryState(), value),
      ),
      save: jest.fn(async (value) => {
        Object.assign(state, value);
        return state;
      }),
    };
    const alertRepository = {
      findOneBy: jest.fn(async ({ id }) =>
        alerts.find((alert) => alert.id === id),
      ),
      create: jest.fn((value) => Object.assign(new SecurityAlert(), value)),
      save: jest.fn(async (value) => {
        if (!value.id) value.id = randomUUID();
        const existing = alerts.findIndex((alert) => alert.id === value.id);
        if (existing < 0) alerts.push(value);
        else alerts[existing] = value;
        return value;
      }),
    };
    const outboxRepository = {
      create: jest.fn((value) =>
        Object.assign(new NotificationOutbox(), value),
      ),
      save: jest.fn(async (value) => {
        if (!value.id) value.id = randomUUID();
        outbox.push(value);
        return value;
      }),
    };

    return {
      getRepository: jest.fn((target) => {
        if (target === AuditCheckpointDeliveryState) return stateRepository;
        if (target === SecurityAlert) return alertRepository;
        if (target === NotificationOutbox) return outboxRepository;
        throw new Error('Unexpected repository');
      }),
    } as unknown as EntityManager;
  }

  function chainHead(eventId: string) {
    return {
      last_event_id: eventId,
      last_hash: 'a'.repeat(64),
      hash_schema_version: 3,
    };
  }
});
