import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';

import { DemoCertificateRevocationService } from '../auth/demo-certificate-revocation.service';
import { AccessController } from './access.controller';
import { AccessService } from './access.service';
import { AccessApprovalService } from './access-approval.service';

describe('AccessController', () => {
  let controller: AccessController;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      controllers: [AccessController],
      providers: [
        {
          provide: ConfigService,
          useValue: { get: jest.fn() },
        },
        {
          provide: DemoCertificateRevocationService,
          useValue: {
            isRevoked: jest.fn().mockResolvedValue(false),
          },
        },
        {
          provide: AccessService,
          useValue: {
            requestAccess: jest.fn(),
          },
        },
        {
          provide: AccessApprovalService,
          useValue: { listMine: jest.fn() },
        },
      ],
    }).compile();

    controller = module.get<AccessController>(AccessController);
  });

  it('should be defined', () => {
    expect(controller).toBeDefined();
  });
});
