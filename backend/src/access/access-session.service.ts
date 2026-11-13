import { randomUUID } from 'node:crypto';

import {
  Injectable,
  Logger,
  NotFoundException,
  OnModuleDestroy,
  Optional,
  UnauthorizedException,
} from '@nestjs/common';

import { TrustedDeviceAccessService } from '../auth/trusted-device-access.service';
import { Resource } from '../resources/resource.entity';
import { AccessRequestService } from './access-request.service';
import { DemoResourceConnectorService } from './demo-resource-connector.service';
import { FormCookieConnectorService } from './form-cookie-connector.service';
import {
  disposeTargetSessionState,
  TargetSessionState,
} from './target-session-state';

export interface ActiveAccessSession {
  id: string;
  owner: string;
  correlationId: string;
  resource: Resource;
  targetSession: TargetSessionState;
  expiresAt: Date | null;
  authorizationValidUntil: number;
  authenticationSessionId?: string;
}

export interface AccessSessionSummary {
  sessionId: string;
  expiresAt: string | null;
  launchUrl: string;
}

@Injectable()
export class AccessSessionService implements OnModuleDestroy {
  private readonly logger = new Logger(AccessSessionService.name);
  private readonly sessions = new Map<string, ActiveAccessSession>();
  private readonly expiredAuthenticationSessions = new Set<string>();
  private readonly cleanupTimer: NodeJS.Timeout;
  private readonly unregisterPresenceExpirationHandler?: () => void;

  constructor(
    private readonly accessRequestService: AccessRequestService,
    private readonly demoResourceConnectorService: DemoResourceConnectorService,
    private readonly formCookieConnectorService: FormCookieConnectorService,
    @Optional()
    private readonly trustedDeviceAccessService?: TrustedDeviceAccessService,
  ) {
    this.cleanupTimer = setInterval(() => {
      void this.expireSessions();
    }, 30_000);
    this.cleanupTimer.unref();
    this.unregisterPresenceExpirationHandler =
      this.trustedDeviceAccessService?.registerTokenPresenceExpirationHandler(
        async ({ sessionId }) => {
          this.expiredAuthenticationSessions.add(sessionId);
          await this.closeAuthenticationSession(sessionId);
        },
      );
  }

  create(
    owner: string,
    correlationId: string,
    resource: Resource,
    targetSession: TargetSessionState,
    authenticationSessionId?: string,
  ): AccessSessionSummary {
    if (
      authenticationSessionId &&
      this.expiredAuthenticationSessions.has(authenticationSessionId)
    ) {
      throw new UnauthorizedException(
        'Сессия аппаратного токена завершена до открытия ресурса',
      );
    }

    const sessionId = randomUUID();
    const ttlSeconds = resource.sessionTtlSeconds ?? 300;
    const expiresAt =
      ttlSeconds === 0
        ? null
        : new Date(
            Date.now() + Math.min(86_400, Math.max(60, ttlSeconds)) * 1000,
          );

    this.sessions.set(sessionId, {
      id: sessionId,
      owner,
      correlationId,
      resource,
      targetSession,
      expiresAt,
      authorizationValidUntil: 0,
      authenticationSessionId,
    });

    return this.toSummary(this.sessions.get(sessionId)!);
  }

  async listOwned(owner: string): Promise<ActiveAccessSession[]> {
    const candidates = [...this.sessions.values()].filter(
      (session) => session.owner === owner,
    );
    const active: ActiveAccessSession[] = [];

    for (const candidate of candidates) {
      try {
        active.push(await this.getOwned(candidate.id, owner));
      } catch (error: unknown) {
        if (!(error instanceof NotFoundException)) {
          throw error;
        }
      }
    }

    return active;
  }

  summarize(session: ActiveAccessSession): AccessSessionSummary {
    return this.toSummary(session);
  }

  async getOwnedForResource(
    owner: string,
    resourceCode: string,
  ): Promise<ActiveAccessSession> {
    const session = [...this.sessions.values()].find(
      (candidate) =>
        candidate.owner === owner && candidate.resource.code === resourceCode,
    );

    if (!session) {
      throw new NotFoundException('Сессия доступа к ресурсу не найдена');
    }

    return this.getOwned(session.id, owner);
  }

  async getOwnedForConnector(
    owner: string,
    connectorType: string,
  ): Promise<ActiveAccessSession> {
    const session = [...this.sessions.values()].find(
      (candidate) =>
        candidate.owner === owner &&
        candidate.resource.connectorType === connectorType,
    );

    if (!session) {
      throw new NotFoundException('Сессия доступа к ресурсу не найдена');
    }

    return this.getOwned(session.id, owner);
  }

  async closeOwnedResourceSessions(
    owner: string,
    resourceCode: string,
  ): Promise<void> {
    const sessions = [...this.sessions.values()].filter(
      (candidate) =>
        candidate.owner === owner && candidate.resource.code === resourceCode,
    );

    for (const session of sessions) {
      await this.finalize(session, 'SESSION_CLOSED');
    }
  }

  async closeOwnedConnectorSessions(
    owner: string,
    connectorType: string,
  ): Promise<void> {
    const sessions = [...this.sessions.values()].filter(
      (candidate) =>
        candidate.owner === owner &&
        candidate.resource.connectorType === connectorType,
    );

    for (const session of sessions) {
      await this.finalize(session, 'SESSION_CLOSED');
    }
  }

  async closeUserSessions(username: string): Promise<number> {
    const normalizedUsername = username.trim().toLowerCase();
    const sessions = [...this.sessions.values()].filter(
      (candidate) =>
        this.readOwnerIdentity(candidate.owner)?.toLowerCase() ===
        normalizedUsername,
    );

    for (const session of sessions) {
      await this.finalize(session, 'SESSION_CLOSED');
    }

    return sessions.length;
  }

  async closeAuthenticationSession(
    authenticationSessionId: string,
  ): Promise<number> {
    const sessions = [...this.sessions.values()].filter(
      (candidate) =>
        candidate.authenticationSessionId === authenticationSessionId,
    );

    for (const session of sessions) {
      try {
        await this.finalize(session, 'SESSION_CLOSED');
      } catch (error: unknown) {
        this.logger.error(
          `Could not finalize a resource session after token removal: ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
    }

    return sessions.length;
  }

  async closeUserResourceSessions(
    username: string,
    resourceCode: string,
  ): Promise<number> {
    const normalizedUsername = username.trim().toLowerCase();
    const sessions = [...this.sessions.values()].filter(
      (candidate) =>
        this.readOwnerIdentity(candidate.owner)?.toLowerCase() ===
          normalizedUsername && candidate.resource.code === resourceCode,
    );

    for (const session of sessions) {
      await this.finalize(session, 'SESSION_CLOSED');
    }
    return sessions.length;
  }

  async closeResourceSessions(resourceCode: string): Promise<number> {
    const sessions = [...this.sessions.values()].filter(
      (candidate) => candidate.resource.code === resourceCode,
    );

    for (const session of sessions) {
      try {
        await this.finalize(session, 'SESSION_CLOSED');
      } catch (error: unknown) {
        this.logger.error(
          `Could not finalize disabled resource session: ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
    }

    return sessions.length;
  }

  private readOwnerIdentity(owner: string): string | undefined {
    const separatorIndex = owner.indexOf(':');
    const identityLength = Number(owner.slice(0, separatorIndex));

    if (
      separatorIndex <= 0 ||
      !Number.isSafeInteger(identityLength) ||
      identityLength <= 0
    ) {
      return undefined;
    }

    const identityStart = separatorIndex + 1;
    const identity = owner.slice(identityStart, identityStart + identityLength);
    const expectedSeparator = owner[identityStart + identityLength];

    return identity.length === identityLength && expectedSeparator === ':'
      ? identity
      : undefined;
  }

  async getOwned(
    sessionId: string,
    owner: string,
  ): Promise<ActiveAccessSession> {
    const session = this.sessions.get(sessionId);

    if (!session || session.owner !== owner) {
      throw new NotFoundException('Сессия доступа не найдена');
    }

    if (session.expiresAt && session.expiresAt.getTime() <= Date.now()) {
      await this.finalize(session, 'SESSION_EXPIRED');
      throw new NotFoundException('Сессия доступа истекла');
    }

    return session;
  }

  async closeOwned(sessionId: string, owner: string): Promise<void> {
    const session = await this.getOwned(sessionId, owner);
    await this.finalize(session, 'SESSION_CLOSED');
  }

  async onModuleDestroy(): Promise<void> {
    clearInterval(this.cleanupTimer);
    this.unregisterPresenceExpirationHandler?.();

    for (const session of [...this.sessions.values()]) {
      try {
        await this.finalize(session, 'SESSION_CLOSED');
      } catch (error: unknown) {
        this.logger.error(
          `Could not finalize access session during shutdown: ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
        await disposeTargetSessionState(session.targetSession);
      }
    }

    this.sessions.clear();
    this.expiredAuthenticationSessions.clear();
  }

  private async expireSessions(): Promise<void> {
    const now = Date.now();
    const expired = [...this.sessions.values()].filter(
      (session) =>
        session.expiresAt !== null && session.expiresAt.getTime() <= now,
    );

    for (const session of expired) {
      try {
        await this.finalize(session, 'SESSION_EXPIRED');
      } catch (error: unknown) {
        this.logger.error(
          `Could not finalize expired access session: ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      }
    }
  }

  private async finalize(
    session: ActiveAccessSession,
    eventType: 'SESSION_CLOSED' | 'SESSION_EXPIRED',
  ): Promise<void> {
    this.sessions.delete(session.id);

    try {
      if (session.targetSession.kind === 'demo-cookie') {
        await this.demoResourceConnectorService.closeSession(
          session.resource,
          session.targetSession,
        );
      } else if (session.targetSession.kind === 'form-cookie') {
        await this.formCookieConnectorService.closeSession(
          session.resource,
          session.targetSession,
        );
      }
    } catch (error: unknown) {
      this.logger.warn(
        `Could not close upstream target session: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    } finally {
      await disposeTargetSessionState(session.targetSession);
      await this.accessRequestService.finalizeActiveSession(
        session.correlationId,
        eventType,
      );
    }
  }

  private toSummary(session: ActiveAccessSession): AccessSessionSummary {
    return {
      sessionId: session.id,
      expiresAt: session.expiresAt?.toISOString() ?? null,
      launchUrl:
        session.resource.connectorType === 'grafana_basic_proxy'
          ? '/grafana/'
          : session.resource.connectorType === 'postgres_broker'
            ? `/postgres/${session.id}/`
            : session.resource.connectorType === 'ssh_broker'
              ? `/ssh/${session.id}/`
              : session.resource.connectorType === 'mail_broker'
                ? `/mail/${session.id}/`
                : session.resource.connectorType === 'demo_cookie_proxy'
                  ? `/demo/${session.id}/`
                  : session.resource.connectorType === 'form_cookie_proxy'
                    ? `/connector/${session.id}/`
                    : `/access/sessions/${session.id}/content`,
    };
  }
}
