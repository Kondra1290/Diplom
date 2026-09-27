import { Test, TestingModule } from '@nestjs/testing';
import { ForbiddenException } from '@nestjs/common';

import { DemoCertificateRevocationService } from '../auth/demo-certificate-revocation.service';
import { LdapService } from '../ldap/ldap.service';
import { AuditController } from './audit.controller';
import { AdministratorStationGuard } from '../auth/administrator-station.guard';
import { AuditService } from './audit.service';
import { AuditCheckpointService } from './audit-checkpoint.service';
import { AuditQueryDto } from './dto/audit-query.dto';

describe('AuditController', () => {
  let controller: AuditController;
  const auditService = {
    findRecent: jest.fn(),
    exportCsv: jest.fn(),
  };
  const checkpointService = {
    status: jest.fn(),
    createAndSend: jest.fn(),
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
          provide: DemoCertificateRevocationService,
          useValue: {
            isRevoked: jest.fn().mockResolvedValue(false),
          },
        },
        {
          provide: AuditService,
          useValue: auditService,
        },
        {
          provide: AuditCheckpointService,
          useValue: checkpointService,
        },
        {
          provide: LdapService,
          useValue: ldapService,
        },
      ],
    })
      .overrideGuard(AdministratorStationGuard)
      .useValue({ canActivate: jest.fn().mockReturnValue(true) })
      .compile();

    controller = module.get<AuditController>(AuditController);
  });

  it('should be defined', () => {
    expect(controller).toBeDefined();
  });

  it('returns recent audit events to a system administrator', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin1',
      role: 'user',
      groups: ['admins'],
      canManageSystem: true,
    });
    auditService.findRecent.mockResolvedValue([{ id: '1' }]);

    const query = Object.assign(new AuditQueryDto(), { limit: 25 });

    await expect(controller.list('admin1', query)).resolves.toEqual([
      { id: '1' },
    ]);
    expect(auditService.findRecent).toHaveBeenCalledWith(query);
  });

  it('rejects a non-administrator', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'ivanov',
      role: 'user',
      groups: ['employees'],
      canManageSystem: false,
    });

    await expect(
      controller.list('ivanov', new AuditQueryDto()),
    ).rejects.toBeInstanceOf(ForbiddenException);
    expect(auditService.findRecent).not.toHaveBeenCalled();
  });

  it('rejects a privileged resource user without system-management rights', async () => {
    ldapService.findIdentity.mockResolvedValue({
      username: 'ivanov',
      role: 'admin',
      groups: ['privileged-resource-users'],
      canManageSystem: false,
    });

    await expect(
      controller.list('ivanov', new AuditQueryDto()),
    ).rejects.toBeInstanceOf(ForbiddenException);
  });
});
