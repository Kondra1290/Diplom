import { randomUUID } from 'node:crypto';

import { ForbiddenException, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

import { AuditEventInput, AuditService } from '../audit/audit.service';
import { createCertificateBoundSessionOwner } from '../auth/certificate-bound-session-owner';
import { OpaAccessInput, OpaService } from '../integrations/opa.service';
import { createPolicyRequestContext } from '../integrations/policy-request-context';
import { CredentialSecret, VaultService } from '../integrations/vault.service';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import { Resource } from '../resources/resource.entity';
import { ResourceService } from '../resources/resource.service';
import { AccessRequestService } from './access-request.service';
import {
  AccessSessionService,
  AccessSessionSummary,
} from './access-session.service';
import { AccessRequestDto } from './dto/access-request.dto';
import {
  DemoProxyRequest,
  DemoProxyResponse,
  DemoResourceConnectorService,
} from './demo-resource-connector.service';
import { ProxiedResourceResponse } from './target-session-state';
import {
  GrafanaConnectorService,
  GrafanaProxyRequest,
  GrafanaProxyResponse,
} from './grafana-connector.service';
import {
  PostgresResourceConnectorService,
  PostgresTableContent,
  PostgresTableSummary,
} from './postgres-resource-connector.service';
import {
  SensitiveCredential,
  scrubCredentialSecret,
} from './sensitive-credential';
import {
  disposeTargetSessionState,
  TargetSessionState,
} from './target-session-state';
import { WebResourceConnectorService } from './web-resource-connector.service';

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

export interface RestorableAccessSession {
  correlationId: string;
  resource: string;
  session: AccessSessionSummary;
}

@Injectable()
export class AccessService {
  private readonly sessionAuthorizationCacheMs: number;

  constructor(
    configService: ConfigService,
    private readonly opaService: OpaService,
    private readonly vaultService: VaultService,
    private readonly ldapService: LdapService,
    private readonly auditService: AuditService,
    private readonly resourceService: ResourceService,
    private readonly accessRequestService: AccessRequestService,
    private readonly accessSessionService: AccessSessionService,
    private readonly webResourceConnectorService: WebResourceConnectorService,
    private readonly grafanaConnectorService: GrafanaConnectorService,
    private readonly demoResourceConnectorService: DemoResourceConnectorService,
    private readonly postgresResourceConnectorService: PostgresResourceConnectorService,
  ) {
    const configuredCacheMs = Number(
      configService.get<string>(
        'ACCESS_SESSION_AUTHORIZATION_CACHE_MS',
        '5000',
      ),
    );

    if (
      !Number.isSafeInteger(configuredCacheMs) ||
      configuredCacheMs < 0 ||
      configuredCacheMs > 5_000
    ) {
      throw new Error(
        'ACCESS_SESSION_AUTHORIZATION_CACHE_MS must be an integer between 0 and 5000',
      );
    }

    this.sessionAuthorizationCacheMs = configuredCacheMs;
  }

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

    await this.requireResourceActiveForRequest(
      resource.code,
      correlationId,
      identityAudit,
    );

    await this.auditService.record({
      ...identityAudit,
      eventTypeCode: 'OPA_ALLOW',
      resultCode: 'ALLOW',
      severityCode: 'INFO',
      actionCode: 'check_access',
    });
    await this.accessRequestService.setStatus(correlationId, 'ALLOWED');

    let rawSecret: CredentialSecret | undefined;
    let credentials: SensitiveCredential | undefined;
    let targetSession: TargetSessionState | undefined;

    try {
      const vaultPath = this.resolveVaultPath(resource, identity);
      rawSecret = await this.vaultService.readSecret<CredentialSecret>(
        vaultPath,
        resource.vaultMount,
      );
      credentials = SensitiveCredential.consume(rawSecret);
      rawSecret = undefined;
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
      try {
        if (resource.connectorType === 'postgres_broker') {
          targetSession =
            await this.postgresResourceConnectorService.createSession(
              resource,
              identity.username,
              identity.groups,
              credentials,
            );
        } else if (resource.connectorType === 'grafana_basic_proxy') {
          targetSession = await this.grafanaConnectorService.createSession(
            resource,
            credentials,
          );
        } else if (resource.connectorType === 'demo_cookie_proxy') {
          targetSession = await this.demoResourceConnectorService.createSession(
            resource,
            credentials,
          );
        } else {
          targetSession = await this.webResourceConnectorService.createSession(
            resource,
            credentials,
          );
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
      } finally {
        credentials.dispose();
        credentials = undefined;
      }

      await this.requireResourceActiveForRequest(
        resource.code,
        correlationId,
        identityAudit,
      );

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
        targetSession,
      );
      targetSession = undefined;

      return {
        allowed: true,
        correlationId,
        resource: dto.resource,
        session,
      };
    } finally {
      scrubCredentialSecret(rawSecret);
      credentials?.dispose();
      await disposeTargetSessionState(targetSession);
    }
  }

  private resolveVaultPath(
    resource: Resource,
    identity: LdapUserIdentity,
  ): string {
    if (resource.connectorType !== 'postgres_broker') {
      return resource.vaultPath;
    }

    if (identity.groups.includes('postgres-demo-editors')) {
      return `${resource.vaultPath}/petrov`;
    }

    if (identity.groups.includes('postgres-demo-readers')) {
      return `${resource.vaultPath}/ivanov`;
    }

    throw new ForbiddenException(
      'Для пользователя не назначена роль PostgreSQL',
    );
  }

  async getSessionContent(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    ipAddress?: string,
  ): Promise<ProxiedResourceResponse> {
    const sessionOwner = createCertificateBoundSessionOwner(
      clientIdentity,
      certificateSerialNumber,
    );
    const session = await this.accessSessionService.getOwned(
      sessionId,
      sessionOwner,
    );
    await this.requireActiveSessionAuthorization(
      session,
      sessionOwner,
      clientIdentity,
      ipAddress,
    );

    if (session.targetSession.kind !== 'static-content') {
      throw new ForbiddenException(
        'The active session does not expose static resource content',
      );
    }

    return session.targetSession.response;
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

  async listActiveSessions(
    clientIdentity: string,
    certificateSerialNumber: string,
    ipAddress?: string,
  ): Promise<RestorableAccessSession[]> {
    const sessionOwner = createCertificateBoundSessionOwner(
      clientIdentity,
      certificateSerialNumber,
    );
    const sessions = await this.accessSessionService.listOwned(sessionOwner);
    const active: RestorableAccessSession[] = [];

    for (const session of sessions) {
      try {
        await this.requireActiveSessionAuthorization(
          session,
          sessionOwner,
          clientIdentity,
          ipAddress,
        );
      } catch (error: unknown) {
        if (error instanceof ForbiddenException) {
          continue;
        }

        throw error;
      }

      active.push({
        correlationId: session.correlationId,
        resource: session.resource.code,
        session: this.accessSessionService.summarize(session),
      });
    }

    return active.sort(
      (left, right) =>
        new Date(right.session.expiresAt).getTime() -
        new Date(left.session.expiresAt).getTime(),
    );
  }

  async proxyGrafana(
    clientIdentity: string,
    certificateSerialNumber: string,
    request: GrafanaProxyRequest,
    ipAddress?: string,
  ): Promise<GrafanaProxyResponse> {
    const sessionOwner = createCertificateBoundSessionOwner(
      clientIdentity,
      certificateSerialNumber,
    );
    const session = await this.accessSessionService.getOwnedForResource(
      sessionOwner,
      'grafana',
    );
    await this.requireActiveSessionAuthorization(
      session,
      sessionOwner,
      clientIdentity,
      ipAddress,
    );

    if (session.targetSession.kind !== 'grafana-cookie') {
      throw new ForbiddenException(
        'The active session is not a Grafana session',
      );
    }

    return this.grafanaConnectorService.proxy(
      session.resource,
      session.targetSession,
      request,
    );
  }

  async proxyDemoResource(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    request: DemoProxyRequest,
    ipAddress?: string,
  ): Promise<DemoProxyResponse> {
    const sessionOwner = createCertificateBoundSessionOwner(
      clientIdentity,
      certificateSerialNumber,
    );
    const session = await this.accessSessionService.getOwned(
      sessionId,
      sessionOwner,
    );
    await this.requireActiveSessionAuthorization(
      session,
      sessionOwner,
      clientIdentity,
      ipAddress,
    );

    if (session.targetSession.kind !== 'demo-cookie') {
      throw new ForbiddenException(
        'The active session is not a demo resource session',
      );
    }

    return this.demoResourceConnectorService.proxy(
      session.resource,
      session.targetSession,
      request,
    );
  }

  async requirePostgresSession(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    ipAddress?: string,
  ): Promise<void> {
    await this.getPostgresSession(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
  }

  async listPostgresTables(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    ipAddress?: string,
  ): Promise<PostgresTableSummary[]> {
    const session = await this.getPostgresSession(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
    return this.postgresResourceConnectorService.listTables(
      session.targetSession,
    );
  }

  async readPostgresTable(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    table: string,
    ipAddress?: string,
  ): Promise<PostgresTableContent> {
    const session = await this.getPostgresSession(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
    return this.postgresResourceConnectorService.readTable(
      session.targetSession,
      table,
    );
  }

  async insertPostgresRow(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    table: string,
    values: unknown,
    ipAddress?: string,
  ): Promise<Record<string, unknown>> {
    const session = await this.getPostgresSession(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
    return this.postgresResourceConnectorService.insertRow(
      session.targetSession,
      table,
      values,
    );
  }

  async updatePostgresRow(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    table: string,
    rowId: number,
    values: unknown,
    ipAddress?: string,
  ): Promise<Record<string, unknown>> {
    const session = await this.getPostgresSession(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
    return this.postgresResourceConnectorService.updateRow(
      session.targetSession,
      table,
      rowId,
      values,
    );
  }

  async deletePostgresRow(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    table: string,
    rowId: number,
    ipAddress?: string,
  ): Promise<void> {
    const session = await this.getPostgresSession(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
    await this.postgresResourceConnectorService.deleteRow(
      session.targetSession,
      table,
      rowId,
    );
  }

  private async getPostgresSession(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    ipAddress?: string,
  ) {
    const sessionOwner = createCertificateBoundSessionOwner(
      clientIdentity,
      certificateSerialNumber,
    );
    const session = await this.accessSessionService.getOwned(
      sessionId,
      sessionOwner,
    );
    await this.requireActiveSessionAuthorization(
      session,
      sessionOwner,
      clientIdentity,
      ipAddress,
    );

    if (session.targetSession.kind !== 'postgres-client') {
      throw new ForbiddenException(
        'The active session is not a PostgreSQL session',
      );
    }

    return session as typeof session & {
      targetSession: Extract<TargetSessionState, { kind: 'postgres-client' }>;
    };
  }

  private async requireResourceActiveForRequest(
    resourceCode: string,
    correlationId: string,
    identityAudit: Pick<
      AuditEventInput,
      'actorUsername' | 'actorRole' | 'actorGroups' | 'objectName' | 'ipAddress'
    >,
  ): Promise<void> {
    try {
      await this.resourceService.findActiveByCode(resourceCode);
    } catch {
      await this.accessRequestService.setStatus(correlationId, 'DENIED');
      await this.auditService.record({
        ...identityAudit,
        correlationId,
        eventTypeCode: 'RESOURCE_DISABLED_ACCESS_DENIED',
        resultCode: 'DENY',
        severityCode: 'WARN',
        actionCode: 'check_access',
        message: 'Resource was disabled while access was being created',
      });
      throw new ForbiddenException('Ресурс отключён администратором системы');
    }
  }

  private async requireActiveSessionAuthorization(
    session: Awaited<ReturnType<AccessSessionService['getOwned']>>,
    sessionOwner: string,
    clientIdentity: string,
    ipAddress?: string,
  ): Promise<void> {
    let resource: Resource;

    try {
      resource = await this.resourceService.findActiveByCode(
        session.resource.code,
      );
    } catch {
      await this.accessSessionService
        .closeOwned(session.id, sessionOwner)
        .catch(() => undefined);
      throw new ForbiddenException('Ресурс отключён администратором системы');
    }

    const requestContext = createPolicyRequestContext(ipAddress);
    const now = Date.now();

    if (
      session.authorizationValidUntil > now &&
      session.authorizationIp === requestContext.ip_address
    ) {
      return;
    }

    try {
      const identity = await this.ldapService.findIdentity(clientIdentity);
      const allowed = await this.opaService.isAllowed({
        user: {
          username: identity.username,
          role: identity.role,
          groups: identity.groups,
        },
        resource: resource.code,
        action: resource.allowedAction,
        request: requestContext,
      });

      if (!allowed) {
        await this.auditService.record({
          correlationId: session.correlationId,
          eventTypeCode: 'OPA_DENY',
          resultCode: 'DENY',
          severityCode: 'WARN',
          actionCode: 'check_access',
          actorUsername: identity.username,
          actorRole: identity.role,
          actorGroups: identity.groups,
          objectName: resource.code,
          ipAddress,
          message: 'Active session authorization was denied',
        });
        throw new ForbiddenException(
          'Права доступа для активной сессии изменились',
        );
      }

      session.authorizationIp = requestContext.ip_address;
      session.authorizationValidUntil = now + this.sessionAuthorizationCacheMs;
    } catch (error: unknown) {
      session.authorizationValidUntil = 0;
      session.authorizationIp = null;
      await this.accessSessionService
        .closeOwned(session.id, sessionOwner)
        .catch(() => undefined);
      throw error;
    }
  }
}
