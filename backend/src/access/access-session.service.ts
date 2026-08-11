import { randomUUID } from 'node:crypto';

import {
  Injectable,
  Logger,
  NotFoundException,
  OnModuleDestroy,
} from '@nestjs/common';

import { Resource } from '../resources/resource.entity';
import { AccessRequestService } from './access-request.service';
import { DemoResourceConnectorService } from './demo-resource-connector.service';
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
  expiresAt: Date;
}

export interface AccessSessionSummary {
  sessionId: string;
  expiresAt: string;
  launchUrl: string;
}

@Injectable()
export class AccessSessionService implements OnModuleDestroy {
  private readonly logger = new Logger(AccessSessionService.name);
  private readonly sessions = new Map<string, ActiveAccessSession>();
  private readonly cleanupTimer: NodeJS.Timeout;

  constructor(
    private readonly accessRequestService: AccessRequestService,
    private readonly demoResourceConnectorService: DemoResourceConnectorService,
  ) {
    this.cleanupTimer = setInterval(() => {
      void this.expireSessions();
    }, 30_000);
    this.cleanupTimer.unref();
  }

  create(
    owner: string,
    correlationId: string,
    resource: Resource,
    targetSession: TargetSessionState,
  ): AccessSessionSummary {
    const sessionId = randomUUID();
    const ttlSeconds = Math.min(
      3600,
      Math.max(60, resource.sessionTtlSeconds || 300),
    );
    const expiresAt = new Date(Date.now() + ttlSeconds * 1000);

    this.sessions.set(sessionId, {
      id: sessionId,
      owner,
      correlationId,
      resource,
      targetSession,
      expiresAt,
    });

    return {
      sessionId,
      expiresAt: expiresAt.toISOString(),
      launchUrl:
        resource.connectorType === 'grafana_basic_proxy'
          ? '/grafana/'
          : resource.connectorType === 'demo_cookie_proxy'
            ? `/demo/${sessionId}/`
            : `/access/sessions/${sessionId}/content`,
    };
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

  async getOwned(
    sessionId: string,
    owner: string,
  ): Promise<ActiveAccessSession> {
    const session = this.sessions.get(sessionId);

    if (!session || session.owner !== owner) {
      throw new NotFoundException('Сессия доступа не найдена');
    }

    if (session.expiresAt.getTime() <= Date.now()) {
      await this.finalize(session, 'SESSION_EXPIRED');
      throw new NotFoundException('Сессия доступа истекла');
    }

    return session;
  }

  async closeOwned(sessionId: string, owner: string): Promise<void> {
    const session = await this.getOwned(sessionId, owner);
    await this.finalize(session, 'SESSION_CLOSED');
  }

  onModuleDestroy(): void {
    clearInterval(this.cleanupTimer);

    for (const session of this.sessions.values()) {
      disposeTargetSessionState(session.targetSession);
    }

    this.sessions.clear();
  }

  private async expireSessions(): Promise<void> {
    const now = Date.now();
    const expired = [...this.sessions.values()].filter(
      (session) => session.expiresAt.getTime() <= now,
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
      }
    } catch (error: unknown) {
      this.logger.warn(
        `Could not close upstream target session: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    } finally {
      disposeTargetSessionState(session.targetSession);
      await this.accessRequestService.finalizeActiveSession(
        session.correlationId,
        eventType,
      );
    }
  }
}
