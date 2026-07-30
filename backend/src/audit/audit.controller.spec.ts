import { Test, TestingModule } from '@nestjs/testing';
import { ForbiddenException } from '@nestjs/common';

import { CertificateRevocationService } from '../auth/certificate-revocation.service';
import { LdapService } from '../ldap/ldap.service';
import { AuditController } from './audit.controller';
import { AuditService } from './audit.service';

describe('AuditController', () => {
  let controller: AuditController;
  const auditService = {
    findRecent: jest.fn(),
  };
  const ldapService = {
    findIdentity: jest.fn(),
  };

  beforeEach(async () => {
    jest.clearAllMocks();

    const module: TestingModule = await Test.createTestingModule({
      controllers: [AuditController],
      providers: [
        {
          provide: CertificateRevocationService,
          useValue: {
            isRevoked: jest.fn().mockResolvedValue(false),
          },
        },
        {
          provide: AuditService,
          useValue: auditService,
        },
        {
          provide: LdapService,
          useValue: ldapService,
        },
      ],
    }).compile();

    controller = module.get<AuditController>(AuditController);
  });

  it('should be defined', () => {
    expect(controller).toBeDefined();
  });

  it('returns recent audit events to an LDAP administrator', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin',
      role: 'admin',
      groups: ['password-manager-admins'],
    });
    auditService.findRecent.mockResolvedValue([{ id: '1' }]);

    await expect(controller.list('admin', { limit: 25 })).resolves.toEqual([
      { id: '1' },
    ]);
    expect(auditService.findRecent).toHaveBeenCalledWith(25);
  });

  it('rejects a non-administrator', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'ivanov',
      role: 'user',
      groups: ['employees'],
    });

    await expect(
      controller.list('ivanov', { limit: 50 }),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(auditService.findRecent).not.toHaveBeenCalled();
  });
});
