import { randomUUID } from 'node:crypto';

import {
  ForbiddenException,
  HttpException,
  HttpStatus,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';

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
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import { Resource } from '../resources/resource.entity';
import { classifyOperationalFailure } from '../diagnostics/operational-error';
import {
  defaultUserAccessPolicy,
  ResourceService,
} from '../resources/resource.service';
import {
  AccessApprovalReservation,
  AccessApprovalService,
} from './access-approval.service';
import { AccessRequestService } from './access-request.service';
import { AccessResponse } from './access-response';
import { AccessSessionService } from './access-session.service';
import { DemoResourceConnectorService } from './demo-resource-connector.service';
import { AccessRequestDto } from './dto/access-request.dto';
import { FormCookieConnectorService } from './form-cookie-connector.service';
import { GrafanaConnectorService } from './grafana-connector.service';
import { PostgresResourceConnectorService } from './postgres-resource-connector.service';
import { SshResourceConnectorService } from './ssh-resource-connector.service';
import { MailResourceConnectorService } from './mail-resource-connector.service';
import {
  SensitiveCredential,
  scrubCredentialSecret,
} from './sensitive-credential';
import {
  disposeTargetSessionState,
  TargetSessionState,
} from './target-session-state';
import { WebResourceConnectorService } from './web-resource-connector.service';

@Injectable()
export class AccessRequestOrchestratorService {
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
    private readonly demoResourceConnectorService: DemoResourceConnectorService,
    private readonly formCookieConnectorService: FormCookieConnectorService,
    private readonly postgresResourceConnectorService: PostgresResourceConnectorService,
    private readonly sshResourceConnectorService: SshResourceConnectorService,
    private readonly accessApprovalService: AccessApprovalService,
    private readonly mailResourceConnectorService?: MailResourceConnectorService,
  ) {}

  async requestAccess(
    clientIdentity: string,
    certificateSerialNumber: string,
    dto: AccessRequestDto,
    ipAddress?: string,
    authenticationSessionId?: string,
  ): Promise<AccessResponse> {
    const correlationId = randomUUID();
    const sessionOwner = createCertificateBoundSessionOwner(
      clientIdentity,
      certificateSerialNumber,
    );
    const policyRequest = createPolicyRequestContext();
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
      if (error instanceof UnauthorizedException) throw error;
      throw this.dependencyUnavailable('LDAP', correlationId);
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
    } catch {
      await this.accessRequestService.setStatus(correlationId, 'ERROR');
      await this.auditService.record({
        ...identityAudit,
        eventTypeCode: 'OPA_ERROR',
        resultCode: 'ERROR',
        severityCode: 'ERROR',
        actionCode: 'check_access',
        message: 'OPA decision request failed',
      });
      throw this.dependencyUnavailable('OPA', correlationId);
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

    let approvalReservation: AccessApprovalReservation | undefined;
    if (resource.approvalRequired) {
      if (dto.approvalId) {
        approvalReservation = await this.accessApprovalService.reserve(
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
    let createdSessionId: string | undefined;

    try {
      await this.accessRequestService.setStatus(correlationId, 'ALLOWED');

      let rawSecret: CredentialSecret | undefined;
      let credentials: SensitiveCredential | undefined;
      let targetSession: TargetSessionState | undefined;

      try {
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
      } catch {
        await this.accessRequestService.setStatus(correlationId, 'ERROR');
        await this.auditService.record({
          ...identityAudit,
          eventTypeCode: 'VAULT_READ_FAILED',
          resultCode: 'ERROR',
          severityCode: 'ERROR',
          actionCode: 'read_secret',
          message: 'Vault read failed',
        });
        throw this.dependencyUnavailable('Vault', correlationId);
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
          } else if (resource.connectorType === 'ssh_broker') {
            targetSession =
              await this.sshResourceConnectorService.createSession(
                resource,
                identity.username,
                identity.groups,
                credentials,
              );
          } else if (resource.connectorType === 'mail_broker') {
            if (!this.mailResourceConnectorService) {
              throw new Error('Mail broker is not registered');
            }
            targetSession =
              await this.mailResourceConnectorService.createSession(
                resource,
                credentials,
              );
          } else if (resource.connectorType === 'grafana_basic_proxy') {
            targetSession = await this.grafanaConnectorService.createSession(
              resource,
              credentials,
            );
          } else if (resource.connectorType === 'demo_cookie_proxy') {
            targetSession =
              await this.demoResourceConnectorService.createSession(
                resource,
                credentials,
              );
          } else if (resource.connectorType === 'form_cookie_proxy') {
            targetSession = await this.formCookieConnectorService.createSession(
              resource,
              credentials,
            );
          } else {
            targetSession =
              await this.webResourceConnectorService.createSession(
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
          const failure = classifyOperationalFailure(error);
          throw new HttpException(
            {
              statusCode:
                failure.code === 'RESOURCE_TIMEOUT'
                  ? HttpStatus.GATEWAY_TIMEOUT
                  : HttpStatus.BAD_GATEWAY,
              code: failure.code,
              scope: 'RESOURCE',
              retryable: failure.retryable,
              correlationId,
              resource: resource.code,
              message: failure.message,
            },
            failure.code === 'RESOURCE_TIMEOUT'
              ? HttpStatus.GATEWAY_TIMEOUT
              : HttpStatus.BAD_GATEWAY,
          );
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
        const session = authenticationSessionId
          ? this.accessSessionService.create(
              sessionOwner,
              correlationId,
              resource,
              targetSession,
              authenticationSessionId,
            )
          : this.accessSessionService.create(
              sessionOwner,
              correlationId,
              resource,
              targetSession,
            );
        createdSessionId = session.sessionId;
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

        if (approvalReservation) {
          await this.accessApprovalService.commit(
            approvalReservation,
            identity.username,
            resource.code,
          );
          approvalReservation = undefined;
        }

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
    } catch (error: unknown) {
      if (createdSessionId) {
        await this.accessSessionService
          .closeOwned(createdSessionId, sessionOwner)
          .catch(() => undefined);
        await this.accessRequestService
          .setStatus(correlationId, 'ERROR')
          .catch(() => undefined);
      }
      if (approvalReservation) {
        await this.accessApprovalService
          .release(approvalReservation, identity.username, resource.code)
          .catch(() => undefined);
      }
      throw error;
    }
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

    if (resource.code === 'postgres-demo') {
      throw new ForbiddenException(
        'Для пользователя не назначена персональная учётная запись PostgreSQL',
      );
    }

    throw new ForbiddenException(
      'Для пользователя не назначена роль PostgreSQL',
    );
  }

  private dependencyUnavailable(
    component: 'LDAP' | 'OPA' | 'Vault',
    correlationId: string,
  ): HttpException {
    return new HttpException(
      {
        statusCode: HttpStatus.SERVICE_UNAVAILABLE,
        code: 'PROJECT_DEPENDENCY_UNAVAILABLE',
        scope: 'SYSTEM',
        component,
        retryable: true,
        correlationId,
        message: `Внутренняя служба ${component} временно недоступна`,
      },
      HttpStatus.SERVICE_UNAVAILABLE,
    );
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
}
