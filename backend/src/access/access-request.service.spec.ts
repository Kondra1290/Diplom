import { ServiceUnavailableException } from '@nestjs/common';
import { DataSource, EntityManager, Repository } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { Resource } from '../resources/resource.entity';
import { AccessRequest } from './access-request.entity';
import { AccessRequestService } from './access-request.service';

describe('AccessRequestService', () => {
  const injectedRepository = {} as Repository<AccessRequest>;
  let repository: {
    find: jest.Mock;
    update: jest.Mock;
  };
  let entityManager: {
    getRepository: jest.Mock;
  };
  let dataSource: {
    transaction: jest.Mock;
  };
  let auditService: {
    record: jest.Mock;
  };
  let service: AccessRequestService;

  beforeEach(() => {
    repository = {
      find: jest.fn(),
      update: jest.fn().mockResolvedValue({ affected: 1 }),
    };
    entityManager = {
      getRepository: jest.fn().mockReturnValue(repository),
    };
    dataSource = {
      transaction: jest.fn((callback: (manager: EntityManager) => unknown) =>
        Promise.resolve(callback(entityManager as unknown as EntityManager)),
      ),
    };
    auditService = {
      record: jest.fn().mockResolvedValue(undefined),
    };
    service = new AccessRequestService(
      injectedRepository,
      dataSource as unknown as DataSource,
      auditService as unknown as AuditService,
    );
  });

  it('marks stale requests as ERROR and writes audit in one transaction', async () => {
    repository.find.mockResolvedValue([
      {
        correlationId: '184c1212-c632-4cf1-bd94-aaff6667fb15',
        actorUsername: 'ivanov',
        actorRole: null,
        actorGroups: null,
        ipAddress: null,
        resource: { code: 'test-app' } as Resource,
      },
    ]);

    await expect(service.recoverStaleRequests()).resolves.toBe(1);
    expect(repository.update).toHaveBeenCalledWith(
      {
        correlationId: '184c1212-c632-4cf1-bd94-aaff6667fb15',
        status: 'PENDING',
      },
      expect.objectContaining({ status: 'ERROR' }),
    );
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'ACCESS_REQUEST_RECOVERED',
        actionCode: 'recover_request',
        actorUsername: 'ivanov',
        objectName: 'test-app',
      }),
      entityManager,
    );
  });

  it('fails closed when recovery cannot complete', async () => {
    dataSource.transaction.mockRejectedValue(new Error('database unavailable'));

    await expect(service.recoverStaleRequests()).rejects.toBeInstanceOf(
      ServiceUnavailableException,
    );
  });
});
