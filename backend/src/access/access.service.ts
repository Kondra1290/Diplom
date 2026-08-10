import { randomUUID } from 'node:crypto';

import { ForbiddenException, Injectable } from '@nestjs/common';

import { AuditEventInput, AuditService } from '../audit/audit.service';
import { createCertificateBoundSessionOwner } from '../auth/certificate-bound-session-owner';
import { OpaAccessInput, OpaService } from '../integrations/opa.service';
import { createPolicyRequestContext } from '../integrations/policy-request-context';
import { CredentialSecret, VaultService } from '../integrations/vault.service';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import { ResourceService } from '../resources/resource.service';
import { AccessRequestService } from './access-request.service';
import {
  AccessSessionService,
  AccessSessionSummary,
} from './access-session.service';
import { AccessRequestDto } from './dto/access-request.dto';
import {
  ProxiedResourceResponse,
  WebResourceConnectorService,
} from './web-resource-connector.service';
import {
  GrafanaConnectorService,
  GrafanaProxyRequest,
  GrafanaProxyResponse,
} from './grafana-connector.service';

export interface AccessDeniedResponse {
  allowed: false;
  correlationId: string;
  reason: 'denied_by_policy';
}

export interface AccessAllowedResponse {
  allowed: true;
  correlationId: string;
  resource: string;
  session: AccessSessionSummary;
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
    private readonly accessSessionService: AccessSessionService,
    private readonly webResourceConnectorService: WebResourceConnectorService,
    private readonly grafanaConnectorService: GrafanaConnectorService,
  ) {}

  async requestAccess(
    clientIdentity: string,
    certificateSerialNumber: string,
    dto: AccessRequestDto,
    ipAddress?: string,
  ): Promise<AccessResponse> {
    const correlationId = randomUUID();
    const sessionOwner = createCertificateBoundSessionOwner(
      clientIdentity,
      certificateSerialNumber,
    );
    const policyRequest = createPolicyRequestContext(ipAddress);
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
      request: policyRequest,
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
      eventTypeCode: 'TARGET_AUTH_STARTED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'authenticate_target',
    });

    try {
      if (resource.connectorType === 'grafana_basic_proxy') {
        await this.grafanaConnectorService.verifyAccess(resource, secret);
      } else {
        await this.webResourceConnectorService.verifyAccess(resource, secret);
      }
    } catch (error: unknown) {
      await this.accessRequestService.setStatus(correlationId, 'ERROR');
      await this.auditService.record({
        ...identityAudit,
        eventTypeCode: 'TARGET_AUTH_FAILED',
        resultCode: 'ERROR',
        severityCode: 'ERROR',
        actionCode: 'authenticate_target',
        message: 'Target resource authentication failed',
      });
      throw error;
    }

    await this.auditService.record({
      ...identityAudit,
      eventTypeCode: 'TARGET_AUTH_SUCCESS',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'authenticate_target',
    });

    await this.accessSessionService.closeOwnedResourceSessions(
      sessionOwner,
      resource.code,
    );
    await this.accessRequestService.setStatus(correlationId, 'ACTIVE');
    await this.auditService.record({
      ...identityAudit,
      eventTypeCode: 'SESSION_OPENED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'open_session',
    });

    const session = this.accessSessionService.create(
      sessionOwner,
      correlationId,
      resource,
      secret,
    );

    return {
      allowed: true,
      correlationId,
      resource: dto.resource,
      session,
    };
  }

  async getSessionContent(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
  ): Promise<ProxiedResourceResponse> {
    const sessionOwner = createCertificateBoundSessionOwner(
      clientIdentity,
      certificateSerialNumber,
    );
    const session = await this.accessSessionService.getOwned(
      sessionId,
      sessionOwner,
    );

    return this.webResourceConnectorService.fetchResource(
      session.resource,
      session.credentials,
    );
  }

  async closeSession(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
  ): Promise<void> {
    const sessionOwner = createCertificateBoundSessionOwner(
      clientIdentity,
      certificateSerialNumber,
    );
    await this.accessSessionService.closeOwned(sessionId, sessionOwner);
  }

  async proxyGrafana(
    clientIdentity: string,
    certificateSerialNumber: string,
    request: GrafanaProxyRequest,
  ): Promise<GrafanaProxyResponse> {
    const sessionOwner = createCertificateBoundSessionOwner(
      clientIdentity,
      certificateSerialNumber,
    );
    const session = await this.accessSessionService.getOwnedForResource(
      sessionOwner,
      'grafana',
    );

    return this.grafanaConnectorService.proxy(
      session.resource,
      session.credentials,
      request,
    );
  }
}
