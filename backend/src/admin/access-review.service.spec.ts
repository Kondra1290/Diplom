/* eslint-disable @typescript-eslint/unbound-method */
import { DataSource } from 'typeorm';
import { ConfigService } from '@nestjs/config';

import { AccessSessionService } from '../access/access-session.service';
import { AuditService } from '../audit/audit.service';
import { UserResourceAccessPolicy } from '../resources/user-resource-access-policy.entity';
import { AccessReviewCampaign, AccessReviewItem } from './access-review.entity';
import { AccessReviewService } from './access-review.service';

describe('AccessReviewService', () => {
  it('revokes the assignment and closes matching live sessions', async () => {
    const item = {
      id: 'item-1',
      campaignId: 'campaign-1',
      policyId: 'policy-1',
      username: 'petrov',
      resourceCode: 'grafana',
      decision: 'PENDING',
      reviewedAt: null,
      reviewedBy: null,
      comment: null,
    };
    const campaign = {
      id: 'campaign-1',
      status: 'OPEN',
      completedAt: null,
    };
    const itemRepository = {
      findOneBy: jest.fn().mockResolvedValue(item),
      save: jest.fn().mockImplementation((value: unknown) => value),
      countBy: jest.fn().mockResolvedValue(0),
      find: jest.fn().mockResolvedValue([item]),
    };
    const campaignRepository = {
      findOneBy: jest.fn().mockResolvedValue(campaign),
      findOneByOrFail: jest.fn().mockResolvedValue(campaign),
      save: jest.fn().mockImplementation((value: unknown) => value),
    };
    const policyRepository = {
      delete: jest.fn().mockResolvedValue({ affected: 1 }),
      update: jest.fn(),
    };
    const manager = {
      getRepository: jest.fn((entity: unknown) => {
        if (entity === AccessReviewItem) return itemRepository;
        if (entity === AccessReviewCampaign) return campaignRepository;
        if (entity === UserResourceAccessPolicy) return policyRepository;
        throw new Error('Unexpected repository');
      }),
    };
    const dataSource = {
      transaction: jest.fn((operation: (value: typeof manager) => unknown) =>
        operation(manager),
      ),
    } as unknown as DataSource;
    const auditService = {
      record: jest.fn().mockResolvedValue(undefined),
    } as unknown as AuditService;
    const accessSessionService = {
      closeUserResourceSessions: jest.fn().mockResolvedValue(1),
    } as unknown as AccessSessionService;
    const service = new AccessReviewService(
      dataSource,
      auditService,
      accessSessionService,
      {
        get: jest.fn((_name: string, fallback: string) => fallback),
      } as unknown as ConfigService,
    );

    const result = await service.decide(
      item.id,
      'REVOKE_REQUIRED',
      'Больше не требуется',
      {
        actor: {
          username: 'admin1',
          displayName: 'Admin User',
          role: 'user',
          groups: ['admins'],
          canManageSystem: true,
          canApproveAccess: false,
        },
      },
    );

    expect(policyRepository.delete).toHaveBeenCalledWith({ id: 'policy-1' });
    expect(accessSessionService.closeUserResourceSessions).toHaveBeenCalledWith(
      'petrov',
      'grafana',
    );
    expect(result).toMatchObject({ id: 'campaign-1', status: 'COMPLETED' });
  });
});
