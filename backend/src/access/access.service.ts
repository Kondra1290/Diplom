import { ForbiddenException, Injectable, Optional } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { DataSource } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { createCertificateBoundSessionOwner } from '../auth/certificate-bound-session-owner';
import {
  createOpaResourcePolicy,
  createOpaUserPolicy,
  OpaService,
} from '../integrations/opa.service';
import { createPolicyRequestContext } from '../integrations/policy-request-context';
import { VaultService } from '../integrations/vault.service';
import { VaultRotationService } from '../integrations/vault-rotation.service';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import { Resource } from '../resources/resource.entity';
import {
  defaultUserAccessPolicy,
  ResourceService,
} from '../resources/resource.service';
import { AccessRequestService } from './access-request.service';
import {
  ActiveAccessSession,
  AccessSessionService,
  AccessSessionSummary,
} from './access-session.service';
import { AccessRequestDto } from './dto/access-request.dto';
import { AccessApprovalService } from './access-approval.service';
import {
  DemoProxyRequest,
  DemoProxyResponse,
  DemoResourceConnectorService,
} from './demo-resource-connector.service';
import {
  ProxiedResourceResponse,
  MailSessionState,
  SshSessionState,
} from './target-session-state';
import {
  GrafanaConnectorService,
  GrafanaProxyRequest,
  GrafanaProxyResponse,
} from './grafana-connector.service';
import {
  PostgresResourceConnectorService,
  PostgresCatalogSummary,
  PostgresSqlExecution,
  PostgresTableContent,
  PostgresTableSummary,
} from './postgres-resource-connector.service';
import { WebResourceConnectorService } from './web-resource-connector.service';
import {
  FormCookieConnectorService,
  FormCookieProxyRequest,
  FormCookieProxyResponse,
} from './form-cookie-connector.service';
import { ResourceOperationService } from './resource-operation.service';
import { AccessRequestOrchestratorService } from './access-request-orchestrator.service';
import { AccessResponse } from './access-response';
import { SshResourceConnectorService } from './ssh-resource-connector.service';
import {
  ActivePostgresSession,
  PostgresSessionOperationService,
} from './postgres-session-operation.service';
import {
  CreatedPostgresManagedAccount,
  PostgresManagedAccountService,
} from './postgres-managed-account.service';
import { MailResourceConnectorService } from './mail-resource-connector.service';

export interface RestorableAccessSession {
  correlationId: string;
  resource: string;
  session: AccessSessionSummary;
}

export interface PostgresSessionCapabilities {
  resourceCode: string;
  databaseRole: string;
  accessMode: 'read_only' | 'read_write';
  canManageAccounts: boolean;
}

export type ActiveSshSession = ActiveAccessSession & {
  targetSession: SshSessionState;
};

export type ActiveMailSession = ActiveAccessSession & {
  targetSession: MailSessionState;
};

@Injectable()
export class AccessService {
  private readonly sessionAuthorizationCacheMs: number;
  private readonly resourceOperations: ResourceOperationService;
  private readonly postgresSessionOperations: PostgresSessionOperationService;
  private readonly postgresManagedAccounts: PostgresManagedAccountService;
  private readonly accessRequestOrchestrator: AccessRequestOrchestratorService;
  private readonly mailResourceConnectorService: MailResourceConnectorService;

  constructor(
    configService: ConfigService,
    private readonly opaService: OpaService,
    vaultService: VaultService,
    private readonly ldapService: LdapService,
    private readonly auditService: AuditService,
    private readonly resourceService: ResourceService,
    accessRequestService: AccessRequestService,
    private readonly accessSessionService: AccessSessionService,
    webResourceConnectorService: WebResourceConnectorService,
    private readonly grafanaConnectorService: GrafanaConnectorService,
    private readonly demoResourceConnectorService: DemoResourceConnectorService,
    private readonly formCookieConnectorService: FormCookieConnectorService,
    postgresResourceConnectorService: PostgresResourceConnectorService,
    accessApprovalService: AccessApprovalService,
    vaultRotationService: VaultRotationService,
    dataSource: DataSource,
    @Optional() resourceOperations?: ResourceOperationService,
    @Optional() postgresSessionOperations?: PostgresSessionOperationService,
    @Optional() postgresManagedAccounts?: PostgresManagedAccountService,
    @Optional() accessRequestOrchestrator?: AccessRequestOrchestratorService,
    @Optional() mailResourceConnectorService?: MailResourceConnectorService,
  ) {
    this.mailResourceConnectorService =
      mailResourceConnectorService ??
      new MailResourceConnectorService(configService);
    this.resourceOperations =
      resourceOperations ??
      new ResourceOperationService(auditService, accessRequestService);
    this.postgresSessionOperations =
      postgresSessionOperations ??
      new PostgresSessionOperationService(
        postgresResourceConnectorService,
        this.resourceOperations,
        accessRequestService,
      );
    this.postgresManagedAccounts =
      postgresManagedAccounts ??
      new PostgresManagedAccountService(
        dataSource,
        postgresResourceConnectorService,
        vaultRotationService,
        auditService,
      );
    this.accessRequestOrchestrator =
      accessRequestOrchestrator ??
      new AccessRequestOrchestratorService(
        opaService,
        vaultService,
        ldapService,
        auditService,
        resourceService,
        accessRequestService,
        accessSessionService,
        webResourceConnectorService,
        grafanaConnectorService,
        demoResourceConnectorService,
        formCookieConnectorService,
        postgresResourceConnectorService,
        new SshResourceConnectorService(configService),
        accessApprovalService,
        this.mailResourceConnectorService,
      );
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

  requestAccess(
    clientIdentity: string,
    certificateSerialNumber: string,
    dto: AccessRequestDto,
    ipAddress?: string,
    authenticationSessionId?: string,
  ): Promise<AccessResponse> {
    return this.accessRequestOrchestrator.requestAccess(
      clientIdentity,
      certificateSerialNumber,
      dto,
      ipAddress,
      authenticationSessionId,
    );
  }

  resolveCurrentIdentity(clientIdentity: string): Promise<LdapUserIdentity> {
    return this.ldapService.findIdentity(clientIdentity);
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
        (right.session.expiresAt
          ? new Date(right.session.expiresAt).getTime()
          : Number.MAX_SAFE_INTEGER) -
        (left.session.expiresAt
          ? new Date(left.session.expiresAt).getTime()
          : Number.MAX_SAFE_INTEGER),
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
    const session = await this.accessSessionService.getOwnedForConnector(
      sessionOwner,
      'grafana_basic_proxy',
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
    const targetSession = session.targetSession;

    return this.resourceOperations.run(
      session.correlationId,
      session.id,
      clientIdentity,
      session.resource.code,
      request.method,
      request.path || '/',
      ipAddress,
      () =>
        this.grafanaConnectorService.proxy(
          session.resource,
          targetSession,
          request,
        ),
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
    const targetSession = session.targetSession;

    return this.resourceOperations.run(
      session.correlationId,
      session.id,
      clientIdentity,
      session.resource.code,
      request.method,
      request.path || '/',
      ipAddress,
      () =>
        this.demoResourceConnectorService.proxy(
          session.resource,
          targetSession,
          request,
        ),
    );
  }

  async proxyFormCookieResource(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    request: FormCookieProxyRequest,
    ipAddress?: string,
  ): Promise<FormCookieProxyResponse> {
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

    if (session.targetSession.kind !== 'form-cookie') {
      throw new ForbiddenException(
        'The active session is not a configurable web connector session',
      );
    }
    const targetSession = session.targetSession;

    return this.resourceOperations.run(
      session.correlationId,
      session.id,
      clientIdentity,
      session.resource.code,
      request.method,
      request.path || '/',
      ipAddress,
      () =>
        this.formCookieConnectorService.proxy(
          session.resource,
          targetSession,
          request,
          session.id,
        ),
    );
  }

  async requirePostgresSession(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    ipAddress?: string,
  ): Promise<PostgresSessionCapabilities> {
    const session = await this.getPostgresSession(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
    return {
      resourceCode: session.resource.code,
      databaseRole: session.targetSession.databaseRole,
      accessMode: session.targetSession.accessMode,
      canManageAccounts:
        session.resource.code === 'postgres-superuser-test' &&
        session.targetSession.databaseRole === 'postgres',
    };
  }

  async requireSshSession(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    ipAddress?: string,
  ): Promise<ActiveSshSession> {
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

    if (session.targetSession.kind !== 'ssh-client') {
      throw new ForbiddenException('The active session is not an SSH session');
    }

    return session as ActiveSshSession;
  }

  async requireMailSession(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    ipAddress?: string,
  ): Promise<ActiveMailSession> {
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

    if (session.targetSession.kind !== 'mail-client') {
      throw new ForbiddenException('The active session is not a mail session');
    }

    return session as ActiveMailSession;
  }

  async runMailOperation<T>(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    method: string,
    operationName: string,
    operation: (session: ActiveMailSession) => Promise<T>,
    ipAddress?: string,
  ): Promise<T> {
    const session = await this.requireMailSession(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
    return this.resourceOperations.run(
      session.correlationId,
      session.id,
      clientIdentity,
      session.resource.code,
      method,
      `/mail/${operationName}`,
      ipAddress,
      () => operation(session),
    );
  }

  async createPostgresManagedAccount(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    input: {
      username: string;
      privilegeProfile:
        'connect_only' | 'query_only' | 'developer' | 'delegated_admin';
    },
    ipAddress?: string,
  ): Promise<CreatedPostgresManagedAccount> {
    const session = await this.getPostgresSession(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
    return this.postgresManagedAccounts.create(
      session,
      clientIdentity,
      input,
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
    return this.postgresSessionOperations.listTables(
      session,
      clientIdentity,
      ipAddress,
    );
  }

  async listPostgresObjects(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    ipAddress?: string,
  ): Promise<PostgresCatalogSummary> {
    const session = await this.getPostgresSession(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
    return this.postgresSessionOperations.listObjects(
      session,
      clientIdentity,
      ipAddress,
    );
  }

  async executePostgresSql(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    sql: string,
    ipAddress?: string,
  ): Promise<PostgresSqlExecution> {
    const session = await this.getPostgresSession(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
    return this.postgresSessionOperations.executeSql(
      session,
      clientIdentity,
      sql,
      ipAddress,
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
    return this.postgresSessionOperations.readTable(
      session,
      clientIdentity,
      table,
      ipAddress,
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
    return this.postgresSessionOperations.insertRow(
      session,
      clientIdentity,
      table,
      values,
      ipAddress,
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
    return this.postgresSessionOperations.updateRow(
      session,
      clientIdentity,
      table,
      rowId,
      values,
      ipAddress,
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
    await this.postgresSessionOperations.deleteRow(
      session,
      clientIdentity,
      table,
      rowId,
      ipAddress,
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

    return session as ActivePostgresSession;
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

    const requestContext = createPolicyRequestContext();
    const now = Date.now();

    if (session.authorizationValidUntil > now) {
      return;
    }

    try {
      const identity = await this.ldapService.findIdentity(clientIdentity);

      if (identity.canManageSystem) {
        throw new ForbiddenException(
          'Учётная запись администратора предназначена только для Консоли управления',
        );
      }

      const userPolicy =
        (await this.resourceService.findUserAccessPolicy(
          identity.username,
          resource.code,
        )) ?? defaultUserAccessPolicy();
      const allowed = await this.opaService.isAllowed({
        user: {
          username: identity.username,
          role: identity.role,
          groups: identity.groups,
        },
        resource: resource.code,
        action: resource.allowedAction,
        request: requestContext,
        policy: createOpaResourcePolicy(resource),
        user_policy: createOpaUserPolicy(userPolicy),
      });

      if (!allowed) {
        await this.auditService.record({
          correlationId: session.correlationId,
          sessionId: session.id,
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

      session.authorizationValidUntil = now + this.sessionAuthorizationCacheMs;
    } catch (error: unknown) {
      session.authorizationValidUntil = 0;
      await this.accessSessionService
        .closeOwned(session.id, sessionOwner)
        .catch(() => undefined);
      throw error;
    }
  }
}
