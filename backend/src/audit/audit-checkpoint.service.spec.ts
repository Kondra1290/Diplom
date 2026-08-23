import { HttpService } from '@nestjs/axios';
import { ServiceUnavailableException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Test, TestingModule } from '@nestjs/testing';
import { DataSource } from 'typeorm';

import { VaultService } from '../integrations/vault.service';
import { AuditCheckpointService } from './audit-checkpoint.service';

describe('AuditCheckpointService', () => {
  let service: AuditCheckpointService;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AuditCheckpointService,
        {
          provide: DataSource,
          useValue: { query: jest.fn() },
        },
        {
          provide: VaultService,
          useValue: { signAuditCheckpoint: jest.fn() },
        },
        {
          provide: HttpService,
          useValue: { post: jest.fn() },
        },
        {
          provide: ConfigService,
          useValue: {
            get: jest.fn((_name: string, fallback: unknown) => fallback),
            getOrThrow: jest.fn(),
          },
        },
      ],
    }).compile();

    service = module.get(AuditCheckpointService);
  });

  afterEach(() => service.onModuleDestroy());

  it('is safely disabled until an independent receiver is configured', () => {
    expect(service.status()).toEqual({
      enabled: false,
      lastEventId: null,
      lastDeliveredAt: null,
      lastError: null,
    });
  });

  it('does not silently accept a manual send while disabled', async () => {
    await expect(service.createAndSend(true)).rejects.toBeInstanceOf(
      ServiceUnavailableException,
    );
  });
});
