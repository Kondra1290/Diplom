import { Test, TestingModule } from '@nestjs/testing';

import { CertificateRevocationService } from '../auth/certificate-revocation.service';
import { AccessController } from './access.controller';
import { AccessService } from './access.service';

describe('AccessController', () => {
  let controller: AccessController;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      controllers: [AccessController],
      providers: [
        {
          provide: CertificateRevocationService,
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
      ],
    }).compile();

    controller = module.get<AccessController>(AccessController);
  });

  it('should be defined', () => {
    expect(controller).toBeDefined();
  });
});
