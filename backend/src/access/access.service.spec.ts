import { Test, TestingModule } from '@nestjs/testing';
import { AuditService } from '../audit/audit.service';
import { OpaService } from '../integrations/opa.service';
import { VaultService } from '../integrations/vault.service';
import { LdapService } from '../ldap/ldap.service';
import { ResourceService } from '../resources/resource.service';
import { AccessRequestService } from './access-request.service';
import { AccessService } from './access.service';

describe('AccessService', () => {
  let service: AccessService;
  const opaService = {
    isAllowed: jest.fn(),
  };
  const vaultService = {
    readSecret: jest.fn(),
  };
  const ldapService = {
    findIdentity: jest.fn(),
  };
  const auditService = {
    record: jest.fn(),
  };
  const resourceService = {
    findActiveByCode: jest.fn(),
  };
  const accessRequestService = {
    createPending: jest.fn(),
    setIdentity: jest.fn(),
    setStatus: jest.fn(),
  };

  beforeEach(async () => {
    jest.clearAllMocks();

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AccessService,
        {
          provide: OpaService,
          useValue: opaService,
        },
        {
          provide: VaultService,
          useValue: vaultService,
        },
        {
          provide: LdapService,
          useValue: ldapService,
        },
        {
          provide: AuditService,
          useValue: auditService,
        },
        {
          provide: ResourceService,
          useValue: resourceService,
        },
        {
          provide: AccessRequestService,
          useValue: accessRequestService,
        },
      ],
    }).compile();

    service = module.get<AccessService>(AccessService);
  });

  it('should be defined', () => {
    expect(service).toBeDefined();
  });

  it('uses LDAP identity for the OPA decision', async () => {
    resourceService.findActiveByCode.mockResolvedValue({
      id: 1,
      code: 'test-app',
      allowedAction: 'read_secret',
      vaultMount: 'secret',
      vaultPath: 'test-app',
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'ivanov',
      displayName: 'Иван Иванов',
      groups: ['employees'],
      role: 'user',
    });
    opaService.isAllowed.mockResolvedValue(false);

    const response = await service.requestAccess('certificate-cn', {
      resource: 'test-app',
      action: 'read_secret',
    });

    expect(response.allowed).toBe(false);
    expect(response.correlationId).toHaveLength(36);
    expect(response).toEqual(
      expect.objectContaining({
        reason: 'denied_by_policy',
      }),
    );

    expect(ldapService.findIdentity).toHaveBeenCalledWith('certificate-cn');
    expect(opaService.isAllowed).toHaveBeenCalledWith({
      user: {
        username: 'ivanov',
        role: 'user',
        groups: ['employees'],
      },
      resource: 'test-app',
      action: 'read_secret',
    });
    expect(vaultService.readSecret).not.toHaveBeenCalled();
    expect(accessRequestService.createPending).toHaveBeenCalledWith(
      expect.any(String),
      expect.objectContaining({ code: 'test-app' }),
      'certificate-cn',
      'read_secret',
      undefined,
    );
    expect(accessRequestService.setStatus).toHaveBeenCalledWith(
      expect.any(String),
      'DENIED',
    );
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'LDAP_IDENTITY_RESOLVED',
        actorUsername: 'ivanov',
        actorGroups: ['employees'],
      }),
    );
    expect(auditService.record).toHaveBeenCalledWith(
      expect.objectContaining({
        eventTypeCode: 'OPA_DENY',
        resultCode: 'DENY',
      }),
    );
  });

  it('reads an allowed resource from its configured Vault path', async () => {
    resourceService.findActiveByCode.mockResolvedValue({
      id: 1,
      code: 'test-app',
      allowedAction: 'read_secret',
      vaultMount: 'secret',
      vaultPath: 'applications/test-app',
    });
    ldapService.findIdentity.mockResolvedValue({
      username: 'admin',
      displayName: 'Administrator',
      groups: ['password-manager-admins'],
      role: 'admin',
    });
    opaService.isAllowed.mockResolvedValue(true);
    vaultService.readSecret.mockResolvedValue({
      username: 'service-user',
      password: 'secret-value',
    });

    const response = await service.requestAccess('admin', {
      resource: 'test-app',
      action: 'read_secret',
    });

    expect(response.allowed).toBe(true);
    expect(vaultService.readSecret).toHaveBeenCalledWith(
      'applications/test-app',
      'secret',
    );
    expect(accessRequestService.setStatus).toHaveBeenLastCalledWith(
      expect.any(String),
      'ISSUED',
    );
  });
});
