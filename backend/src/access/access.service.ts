import { createHash, randomBytes, randomUUID } from 'node:crypto';

import { ForbiddenException, HttpException, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { DataSource } from 'typeorm';

import { AuditEventInput, AuditService } from '../audit/audit.service';
import { createCertificateBoundSessionOwner } from '../auth/certificate-bound-session-owner';
import {
  createOpaResourcePolicy,
  createOpaUserPolicy,
  OpaAccessInput,
  OpaService,
} from '../integrations/opa.service';
import { createPolicyRequestContext } from '../integrations/policy-request-context';
import { CredentialSecret, VaultService } from '../integrations/vault.service';
import { VaultRotationService } from '../integrations/vault-rotation.service';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import { Resource } from '../resources/resource.entity';
import { CredentialReference } from '../resources/credential-reference.entity';
import {
  defaultUserAccessPolicy,
  ResourceService,
} from '../resources/resource.service';
import { AccessRequestService } from './access-request.service';
import {
  AccessSessionService,
  AccessSessionSummary,
} from './access-session.service';
import { AccessRequestDto } from './dto/access-request.dto';
import {
  AccessApprovalService,
  AccessApprovalSummary,
} from './access-approval.service';
import { PostgresJitAccountService } from './postgres-jit-account.service';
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
  PostgresCatalogSummary,
  PostgresSqlExecution,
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
import {
  FormCookieConnectorService,
  FormCookieProxyRequest,
  FormCookieProxyResponse,
} from './form-cookie-connector.service';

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

export interface AccessPendingApprovalResponse {
  allowed: false;
  pendingApproval: true;
  correlationId: string;
  resource: string;
  approval: AccessApprovalSummary;
}

export type AccessResponse =
  AccessDeniedResponse | AccessAllowedResponse | AccessPendingApprovalResponse;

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

export interface CreatedPostgresManagedAccount {
  id: string;
  username: string;
  label: string;
  privilegeProfile: 'query_only' | 'developer' | 'delegated_admin';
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
    private readonly formCookieConnectorService: FormCookieConnectorService,
    private readonly postgresResourceConnectorService: PostgresResourceConnectorService,
    private readonly accessApprovalService: AccessApprovalService,
    private readonly postgresJitAccountService: PostgresJitAccountService,
    private readonly vaultRotationService: VaultRotationService,
    private readonly dataSource: DataSource,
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
      certificateSerialNumber,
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

    if (identity.canManageSystem) {
      await this.accessRequestService.setStatus(correlationId, 'DENIED');
      await this.auditService.record({
        ...identityAudit,
        eventTypeCode: 'OPA_DENY',
        resultCode: 'DENY',
        severityCode: 'WARN',
        actionCode: 'check_access',
        message:
          'System management identities cannot access protected resources',
      });

      return {
        allowed: false,
        correlationId,
        reason: 'denied_by_policy',
      };
    }

    const opaInput: OpaAccessInput = {
      user: {
        username: identity.username,
        role: identity.role,
        groups: identity.groups,
      },
      resource: dto.resource,
      action: dto.action,
      request: policyRequest,
      policy: createOpaResourcePolicy(resource),
      user_policy: createOpaUserPolicy(
        (await this.resourceService.findUserAccessPolicy(
          identity.username,
          resource.code,
        )) ?? defaultUserAccessPolicy(),
      ),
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

    if (resource.approvalRequired) {
      if (dto.approvalId) {
        await this.accessApprovalService.consume(
          dto.approvalId,
          identity.username,
          resource.code,
        );
      } else {
        const approval = await this.accessApprovalService.create(
          correlationId,
          identity,
          resource,
          dto.justification ?? '',
          ipAddress,
        );
        await this.accessRequestService.setStatus(
          correlationId,
          'AWAITING_APPROVAL',
        );
        return {
          allowed: false,
          pendingApproval: true,
          correlationId,
          resource: resource.code,
          approval,
        };
      }
    }
    await this.accessRequestService.setStatus(correlationId, 'ALLOWED');

    let rawSecret: CredentialSecret | undefined;
    let credentials: SensitiveCredential | undefined;
    let targetSession: TargetSessionState | undefined;

    try {
      if (!(
        resource.connectorType === 'postgres_broker' && resource.dynamicAccounts
      )) {
        const assignedCredential =
          await this.resourceService.findUserCredentialReference(
            identity.username,
            resource.code,
          );
        if (assignedCredential) {
          resource.credentialReferenceId = assignedCredential.id;
          resource.vaultMount = assignedCredential.vaultMount;
          resource.vaultPath = assignedCredential.vaultPath;
        }
        const vaultPath = this.resolveVaultPath(
          resource,
          identity,
          Boolean(assignedCredential),
        );
        rawSecret = await this.vaultService.readSecret<CredentialSecret>(
          vaultPath,
          resource.vaultMount,
        );
        credentials = SensitiveCredential.consume(rawSecret);
        rawSecret = undefined;
      }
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
          targetSession = resource.dynamicAccounts
            ? await this.postgresJitAccountService.create(
                correlationId,
                resource,
                identity,
              )
            : await this.postgresResourceConnectorService.createSession(
                resource,
                identity.username,
                identity.groups,
                credentials!,
              );
        } else if (resource.connectorType === 'grafana_basic_proxy') {
          targetSession = await this.grafanaConnectorService.createSession(
            resource,
            credentials!,
          );
        } else if (resource.connectorType === 'demo_cookie_proxy') {
          targetSession = await this.demoResourceConnectorService.createSession(
            resource,
            credentials!,
          );
        } else if (resource.connectorType === 'form_cookie_proxy') {
          targetSession = await this.formCookieConnectorService.createSession(
            resource,
            credentials!,
          );
        } else {
          targetSession = await this.webResourceConnectorService.createSession(
            resource,
            credentials!,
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
        credentials?.dispose();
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

      if (resource.connectorType === 'grafana_basic_proxy') {
        await this.accessSessionService.closeOwnedConnectorSessions(
          sessionOwner,
          resource.connectorType,
        );
      } else {
        await this.accessSessionService.closeOwnedResourceSessions(
          sessionOwner,
          resource.code,
        );
      }
      await this.accessRequestService.setStatus(correlationId, 'ACTIVE');
      const session = this.accessSessionService.create(
        sessionOwner,
        correlationId,
        resource,
        targetSession,
      );
      targetSession = undefined;
      await this.accessRequestService.setSessionDetails(
        correlationId,
        session.sessionId,
        resource,
      );
      await this.auditService.record({
        ...identityAudit,
        sessionId: session.sessionId,
        eventTypeCode: 'SESSION_OPENED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'open_session',
        message: `Session ${session.sessionId} opened`,
      });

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

  resolveCurrentIdentity(clientIdentity: string): Promise<LdapUserIdentity> {
    return this.ldapService.findIdentity(clientIdentity);
  }

  private resolveVaultPath(
    resource: Resource,
    identity: LdapUserIdentity,
    hasExplicitAssignment = false,
  ): string {
    if (hasExplicitAssignment) return resource.vaultPath;

    if (resource.connectorType !== 'postgres_broker') {
      return resource.vaultPath;
    }

    if (resource.code === 'postgres-superuser-test') {
      if (identity.groups.includes('resource-postgres-superuser-test-users')) {
        return resource.vaultPath;
      }

      throw new ForbiddenException(
        'Для пользователя не назначен тестовый профиль суперпользователя PostgreSQL',
      );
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

    return this.runResourceOperation(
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

    return this.runResourceOperation(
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

    return this.runResourceOperation(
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

  async createPostgresManagedAccount(
    clientIdentity: string,
    certificateSerialNumber: string,
    sessionId: string,
    input: {
      username: string;
      privilegeProfile: 'query_only' | 'developer' | 'delegated_admin';
    },
    ipAddress?: string,
  ): Promise<CreatedPostgresManagedAccount> {
    const session = await this.getPostgresSession(
      clientIdentity,
      certificateSerialNumber,
      sessionId,
      ipAddress,
    );
    if (
      session.resource.code !== 'postgres-superuser-test' ||
      session.targetSession.databaseRole !== 'postgres'
    ) {
      throw new ForbiddenException(
        'Создание PostgreSQL-учётных записей разрешено только через postgres-superuser-test',
      );
    }

    const username = input.username.trim().toLowerCase();
    const id = randomUUID();
    const vaultMount = 'secret';
    const vaultPath = `postgres-demo/managed/${username}`;
    const label = `PostgreSQL — ${username}`;
    const passwordBuffer = randomBytes(36);
    let password = passwordBuffer.toString('base64url');
    let targetCreated = false;
    let vaultCreated = false;

    try {
      const repository = this.dataSource.getRepository(CredentialReference);
      const duplicate = await repository.findOne({
        where: [{ label }, { vaultMount, vaultPath }],
      });
      if (duplicate) {
        throw new ForbiddenException(
          'Управляемая PostgreSQL-учётная запись уже зарегистрирована',
        );
      }

      await this.postgresResourceConnectorService.createManagedAccount(
        session.targetSession,
        username,
        password,
        input.privilegeProfile,
      );
      targetCreated = true;

      await this.vaultRotationService.writeCredential(
        vaultMount,
        vaultPath,
        { username, password },
        0,
      );
      vaultCreated = true;

      const reference = repository.create({
        id,
        label,
        vaultMount,
        vaultPath,
        connectorType: 'postgres_broker',
        targetUrl: session.resource.targetUrl,
        active: true,
        accountType: 'SERVICE_SIMPLE',
        dependencyMode: 'NONE',
        rotationEnabled: false,
        rotationIntervalSeconds: 86_400,
        lastRotationAt: null,
        nextRotationAt: null,
        lastVerifiedAt: new Date(),
        verificationStatus: 'OK',
        verificationError: null,
      });
      await repository.save(reference);

      await this.auditService.record({
        correlationId: session.correlationId,
        sessionId: session.id,
        eventTypeCode: 'MANAGED_ACCOUNT_LIFECYCLE_UPDATED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'update_managed_account_lifecycle',
        objectTypeCode: 'TARGET_RESOURCE',
        actorUsername: clientIdentity,
        objectName: username,
        ipAddress,
        message: `Создана управляемая PostgreSQL-роль с профилем ${input.privilegeProfile}`,
      });

      return { id, username, label, privilegeProfile: input.privilegeProfile };
    } catch (error: unknown) {
      if (vaultCreated) {
        await this.vaultRotationService
          .deleteCredential(vaultMount, vaultPath)
          .catch(() => undefined);
      }
      if (targetCreated) {
        await this.postgresResourceConnectorService
          .dropManagedAccount(session.targetSession, username)
          .catch(() => undefined);
      }
      throw error;
    } finally {
      password = '';
      passwordBuffer.fill(0);
    }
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
    return this.runResourceOperation(
      session.correlationId,
      session.id,
      clientIdentity,
      session.resource.code,
      'GET',
      'postgres.tables',
      ipAddress,
      () =>
        this.postgresResourceConnectorService.listTables(session.targetSession),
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
    return this.runResourceOperation(
      session.correlationId,
      session.id,
      clientIdentity,
      session.resource.code,
      'GET',
      'postgres.objects',
      ipAddress,
      () =>
        this.postgresResourceConnectorService.listObjects(
          session.targetSession,
        ),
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
    const queryHash = createHash('sha256').update(sql, 'utf8').digest('hex');
    const startedAt = Date.now();
    const inferredCommand = this.inferSqlCommand(sql);
    const readOnlyCommands = new Set([
      'SELECT',
      'SHOW',
      'FETCH',
      'MOVE',
      'VALUES',
      'TABLE',
    ]);

    try {
      const result = await this.postgresResourceConnectorService.executeSql(
        session.targetSession,
        sql,
      );
      const commandSummary = (
        result.commands.join('+') || inferredCommand
      ).slice(0, 80);
      await this.recordResourceActivity(
        session.correlationId,
        session.id,
        clientIdentity,
        session.resource.code,
        'POST',
        `postgres.sql.${commandSummary}.sha256:${queryHash.slice(0, 32)}`,
        ipAddress,
        'SUCCESS',
        Date.now() - startedAt,
        undefined,
        result.rowsAffected,
        result.mutating,
      );
      await this.accessRequestService.recordSessionActivity(
        session.correlationId,
        false,
      );
      return result;
    } catch (error: unknown) {
      await this.recordResourceActivity(
        session.correlationId,
        session.id,
        clientIdentity,
        session.resource.code,
        'POST',
        `postgres.sql.${inferredCommand}.sha256:${queryHash.slice(0, 32)}`,
        ipAddress,
        'ERROR',
        Date.now() - startedAt,
        this.readErrorStatus(error),
        undefined,
        !readOnlyCommands.has(inferredCommand),
      ).catch(() => undefined);
      await this.accessRequestService
        .recordSessionActivity(session.correlationId, true)
        .catch(() => undefined);
      throw error;
    }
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
    return this.runResourceOperation(
      session.correlationId,
      session.id,
      clientIdentity,
      session.resource.code,
      'GET',
      `postgres.table.${table}`,
      ipAddress,
      () =>
        this.postgresResourceConnectorService.readTable(
          session.targetSession,
          table,
        ),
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
    return this.runResourceOperation(
      session.correlationId,
      session.id,
      clientIdentity,
      session.resource.code,
      'POST',
      `postgres.table.${table}`,
      ipAddress,
      () =>
        this.postgresResourceConnectorService.insertRow(
          session.targetSession,
          table,
          values,
        ),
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
    return this.runResourceOperation(
      session.correlationId,
      session.id,
      clientIdentity,
      session.resource.code,
      'PATCH',
      `postgres.table.${table}.${rowId}`,
      ipAddress,
      () =>
        this.postgresResourceConnectorService.updateRow(
          session.targetSession,
          table,
          rowId,
          values,
        ),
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
    await this.runResourceOperation(
      session.correlationId,
      session.id,
      clientIdentity,
      session.resource.code,
      'DELETE',
      `postgres.table.${table}.${rowId}`,
      ipAddress,
      () =>
        this.postgresResourceConnectorService.deleteRow(
          session.targetSession,
          table,
          rowId,
        ),
    );
  }

  private async runResourceOperation<T>(
    correlationId: string,
    sessionId: string,
    username: string,
    resourceCode: string,
    method: string,
    operation: string,
    ipAddress: string | undefined,
    execute: () => Promise<T>,
  ): Promise<T> {
    const startedAt = Date.now();
    try {
      const result = await execute();
      await this.recordResourceActivity(
        correlationId,
        sessionId,
        username,
        resourceCode,
        method,
        operation,
        ipAddress,
        'SUCCESS',
        Date.now() - startedAt,
        this.readTargetStatus(result, method),
        this.readRowsAffected(result, method),
      );
      await this.accessRequestService.recordSessionActivity(
        correlationId,
        false,
      );
      return result;
    } catch (error: unknown) {
      await this.recordResourceActivity(
        correlationId,
        sessionId,
        username,
        resourceCode,
        method,
        operation,
        ipAddress,
        'ERROR',
        Date.now() - startedAt,
        this.readErrorStatus(error),
      ).catch(() => undefined);
      await this.accessRequestService
        .recordSessionActivity(correlationId, true)
        .catch(() => undefined);
      throw error;
    }
  }

  private async recordResourceActivity(
    correlationId: string,
    sessionId: string,
    username: string,
    resourceCode: string,
    method: string,
    operation: string,
    ipAddress?: string,
    resultCode: 'SUCCESS' | 'ERROR' = 'SUCCESS',
    durationMs?: number,
    targetStatus?: number,
    rowsAffected?: number,
    changesResourceOverride?: boolean,
  ): Promise<void> {
    const normalizedMethod = method.toUpperCase();
    const changesResource =
      changesResourceOverride ??
      ['POST', 'PUT', 'PATCH', 'DELETE'].includes(normalizedMethod);

    if (
      !changesResource &&
      operation !== 'postgres.tables' &&
      operation !== 'postgres.objects' &&
      !operation.startsWith('postgres.table.') &&
      !operation.startsWith('/api/')
    ) {
      return;
    }

    await this.auditService.record({
      correlationId,
      sessionId,
      eventTypeCode: changesResource
        ? 'TARGET_RESOURCE_CHANGED'
        : 'TARGET_RESOURCE_READ',
      resultCode,
      severityCode: resultCode === 'SUCCESS' ? 'INFO' : 'WARN',
      actionCode: 'use_resource_session',
      objectTypeCode: 'TARGET_RESOURCE',
      actorUsername: username,
      objectName: resourceCode,
      ipAddress,
      message: `${normalizedMethod} ${operation} ${resultCode}`.slice(0, 500),
      targetOperation: operation.slice(0, 255),
      targetStatus,
      durationMs,
      rowsAffected,
    });
  }

  private inferSqlCommand(sql: string): string {
    const withoutLeadingComments = sql
      .replace(/^\s*(?:--[^\r\n]*(?:\r?\n|$)|\/\*[\s\S]*?\*\/\s*)*/u, '')
      .trimStart();
    const match = withoutLeadingComments.match(/^([a-z]+)/iu);
    return (match?.[1] || 'UNKNOWN').toUpperCase().slice(0, 32);
  }

  private readTargetStatus(result: unknown, method: string): number {
    if (typeof result === 'object' && result !== null && 'status' in result) {
      const status = (result as { status?: unknown }).status;
      if (typeof status === 'number' && Number.isInteger(status)) return status;
    }

    return method.toUpperCase() === 'POST'
      ? 201
      : method.toUpperCase() === 'DELETE'
        ? 204
        : 200;
  }

  private readRowsAffected(
    result: unknown,
    method: string,
  ): number | undefined {
    if (Array.isArray(result)) return result.length;
    if (typeof result === 'object' && result !== null) {
      const rows = (result as { rows?: unknown }).rows;
      if (Array.isArray(rows)) return rows.length;
      const rowCount = (result as { rowCount?: unknown }).rowCount;
      if (typeof rowCount === 'number' && rowCount >= 0) return rowCount;
    }

    return ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase())
      ? 1
      : undefined;
  }

  private readErrorStatus(error: unknown): number | undefined {
    if (error instanceof HttpException) return error.getStatus();
    if (typeof error === 'object' && error !== null && 'response' in error) {
      const response = (error as { response?: { status?: unknown } }).response;
      if (typeof response?.status === 'number') return response.status;
    }
    return undefined;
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
