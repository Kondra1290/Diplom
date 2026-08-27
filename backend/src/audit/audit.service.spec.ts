import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { DataSource } from 'typeorm';
import { AuditService } from './audit.service';
import { AuditQueryDto } from './dto/audit-query.dto';

describe('AuditService', () => {
  let service: AuditService;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AuditService,
        {
          provide: ConfigService,
          useValue: { get: jest.fn().mockReturnValue(undefined) },
        },
        {
          provide: DataSource,
          useValue: {
            getRepository: jest.fn(),
          },
        },
      ],
    }).compile();

    service = module.get<AuditService>(AuditService);
  });

  it('should be defined', () => {
    expect(service).toBeDefined();
  });

  it('protects CSV export from spreadsheet formula injection', async () => {
    jest.spyOn(service, 'findRecent').mockResolvedValue([
      {
        id: '1',
        createdAt: new Date('2026-07-30T12:00:00Z'),
        correlationId: '00000000-0000-4000-8000-000000000001',
        sessionId: '00000000-0000-4000-8000-000000000002',
        eventType: 'RESOURCE_UPDATED',
        result: 'SUCCESS',
        severity: 'INFO',
        action: 'update_resource',
        actorUsername: 'ivanov',
        actorRole: 'admin',
        actorGroups: ['privileged-resource-users'],
        objectName: 'reports',
        ipAddress: '127.0.0.1',
        message: '=HYPERLINK("https://example.invalid")',
        targetOperation: null,
        targetStatus: null,
        durationMs: null,
        rowsAffected: null,
      },
    ]);

    const csv = await service.exportCsv(new AuditQueryDto());

    expect(csv).toContain('"\'=HYPERLINK(""https://example.invalid"")"');
  });
});
