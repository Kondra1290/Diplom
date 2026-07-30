import { randomUUID } from 'node:crypto';

import { ForbiddenException, Injectable } from '@nestjs/common';

import { AuditEventInput, AuditService } from '../audit/audit.service';
import { OpaAccessInput, OpaService } from '../integrations/opa.service';
import { CredentialSecret, VaultService } from '../integrations/vault.service';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import { ResourceService } from '../resources/resource.service';
import { AccessRequestService } from './access-request.service';
import { AccessRequestDto } from './dto/access-request.dto';

export interface AccessDeniedResponse {
  allowed: false;
  correlationId: string;
  reason: 'denied_by_policy';
}

export interface AccessAllowedResponse {
  allowed: true;
  correlationId: string;
  resource: string;
  secret: CredentialSecret;
}

export type AccessResponse = AccessDeniedResponse | AccessAllowedResponse;

@Injectable()
export class AccessService {
  constructor(
    private readonly opaService: OpaService,
    private readonly vaultService: VaultService,
    private readonly ldapService: LdapService,
    private readonly auditService: AuditService,
    private readonly resourceService: ResourceService,
    private readonly accessRequestService: AccessRequestService,
  ) {}

  async requestAccess(
    clientIdentity: string,
    dto: AccessRequestDto,
    ipAddress?: string,
  ): Promise<AccessResponse> {
    const correlationId = randomUUID();
    const resource = await this.resourceService.findActiveByCode(dto.resource);

    if (resource.allowedAction !== dto.action) {
      throw new ForbiddenException(
        'Запрошенное действие недоступно для этого ресурса',
      );
    }

    await this.accessRequestService.createPending(
      correlationId,
      resource,
      clientIdentity,
      dto.action,
      ipAddress,
    );

    const baseAudit: Pick<
      AuditEventInput,
      'correlationId' | 'actorUsername' | 'objectName' | 'ipAddress'
    > = {
      correlationId,
      actorUsername: clientIdentity,
      objectName: dto.resource,
      ipAddress,
    };

    await this.auditService.record({
      ...baseAudit,
      eventTypeCode: 'ACCESS_REQUEST_CREATED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'request_access',
    });

    let identity: LdapUserIdentity;

    try {
      identity = await this.ldapService.findIdentity(clientIdentity);
    } catch (error: unknown) {
      await this.accessRequestService.setStatus(correlationId, 'ERROR');
      await this.auditService.record({
        ...baseAudit,
        eventTypeCode: 'LDAP_IDENTITY_FAILED',
        resultCode: 'ERROR',
        severityCode: 'WARN',
        actionCode: 'resolve_identity',
        message: 'LDAP identity lookup failed',
      });
      throw error;
    }

    await this.accessRequestService.setIdentity(correlationId, identity);

    const identityAudit = {
      ...baseAudit,
      actorUsername: identity.username,
      actorRole: identity.role,
      actorGroups: identity.groups,
    };

    await this.auditService.record({
      ...identityAudit,
      eventTypeCode: 'LDAP_IDENTITY_RESOLVED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'resolve_identity',
    });

    const opaInput: OpaAccessInput = {
      user: {
        username: identity.username,
        role: identity.role,
        groups: identity.groups,
      },
      resource: dto.resource,
      action: dto.action,
    };

    let allowed: boolean;

    try {
      allowed = await this.opaService.isAllowed(opaInput);
    } catch (error: unknown) {
      await this.accessRequestService.setStatus(correlationId, 'ERROR');
      await this.auditService.record({
        ...identityAudit,
        eventTypeCode: 'OPA_ERROR',
        resultCode: 'ERROR',
        severityCode: 'ERROR',
        actionCode: 'check_access',
        message: 'OPA decision request failed',
      });
      throw error;
    }

    if (!allowed) {
      await this.accessRequestService.setStatus(correlationId, 'DENIED');
      await this.auditService.record({
        ...identityAudit,
        eventTypeCode: 'OPA_DENY',
        resultCode: 'DENY',
        severityCode: 'WARN',
        actionCode: 'check_access',
      });

      return {
        allowed: false,
        correlationId,
        reason: 'denied_by_policy',
      };
    }

    await this.auditService.record({
      ...identityAudit,
      eventTypeCode: 'OPA_ALLOW',
      resultCode: 'ALLOW',
      severityCode: 'INFO',
      actionCode: 'check_access',
    });
    await this.accessRequestService.setStatus(correlationId, 'ALLOWED');

    let secret: CredentialSecret;

    try {
      secret = await this.vaultService.readSecret<CredentialSecret>(
        resource.vaultPath,
        resource.vaultMount,
      );
    } catch (error: unknown) {
      await this.accessRequestService.setStatus(correlationId, 'ERROR');
      await this.auditService.record({
        ...identityAudit,
        eventTypeCode: 'VAULT_READ_FAILED',
        resultCode: 'ERROR',
        severityCode: 'ERROR',
        actionCode: 'read_secret',
        message: 'Vault read failed',
      });
      throw error;
    }

    await this.auditService.record({
      ...identityAudit,
      eventTypeCode: 'VAULT_READ_SUCCESS',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'read_secret',
    });
    await this.auditService.record({
      ...identityAudit,
      eventTypeCode: 'SECRET_ISSUED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'issue_secret',
    });
    await this.accessRequestService.setStatus(correlationId, 'ISSUED');

    return {
      allowed: true,
      correlationId,
      resource: dto.resource,
      secret,
    };
  }
}
