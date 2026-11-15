import { createHash, randomUUID } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { Agent } from 'node:https';

import { HttpService } from '@nestjs/axios';
import {
  Injectable,
  Logger,
  OnModuleDestroy,
  OnModuleInit,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { DataSource, EntityManager } from 'typeorm';
import { firstValueFrom } from 'rxjs';

import { VaultService } from '../integrations/vault.service';
import {
  AUDIT_CHECKPOINT_PROTOCOL_VERSION,
  AuditCheckpointPayloadV2,
  canonicalizeAuditCheckpoint,
} from './audit-checkpoint.protocol';
import { AuditCheckpointDeliveryState } from './audit-checkpoint-state.entity';
import { NotificationOutbox, SecurityAlert } from './security-alert.entity';

interface AuditChainHead {
  last_event_id: string;
  last_hash: string;
  hash_schema_version: number;
}

export interface AuditCheckpointStatus {
  enabled: boolean;
  lastEventId: string | null;
  lastAttemptAt: string | null;
  lastDeliveredAt: string | null;
  nextAttemptAt: string | null;
  consecutiveFailures: number;
  alertOpen: boolean;
  lastError: string | null;
}

@Injectable()
export class AuditCheckpointService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(AuditCheckpointService.name);
  private readonly enabled: boolean;
  private readonly checkpointUrl?: string;
  private readonly intervalMs: number;
  private readonly requestTimeoutMs: number;
  private readonly maximumBackoffMs: number;
  private readonly alertAfterMs: number;
  private readonly transitMount: string;
  private readonly transitKey: string;
  private readonly systemId?: string;
  private readonly environmentId?: string;
  private readonly chainId?: string;
  private readonly alertWebhookEnabled: boolean;
  private readonly httpsAgent?: Agent;
  private timer?: NodeJS.Timeout;
  private sending = false;
  private shuttingDown = false;
  private currentStatus: AuditCheckpointStatus;

  constructor(
    private readonly dataSource: DataSource,
    private readonly vaultService: VaultService,
    private readonly httpService: HttpService,
    configService: ConfigService,
  ) {
    this.enabled =
      configService.get<string>('AUDIT_CHECKPOINT_ENABLED', 'false') === 'true';
    this.intervalMs =
      this.readNumberSetting(
        configService,
        'AUDIT_CHECKPOINT_INTERVAL_SECONDS',
        300,
        60,
      ) * 1000;
    this.requestTimeoutMs = this.readNumberSetting(
      configService,
      'AUDIT_CHECKPOINT_TIMEOUT_MS',
      5_000,
      1_000,
      30_000,
    );
    this.maximumBackoffMs =
      this.readNumberSetting(
        configService,
        'AUDIT_CHECKPOINT_MAX_BACKOFF_SECONDS',
        900,
        60,
      ) * 1000;
    this.alertAfterMs =
      this.readNumberSetting(
        configService,
        'AUDIT_CHECKPOINT_ALERT_AFTER_SECONDS',
        900,
        60,
      ) * 1000;
    this.transitMount = configService.get<string>(
      'AUDIT_CHECKPOINT_TRANSIT_MOUNT',
      'transit',
    );
    this.transitKey = configService.get<string>(
      'AUDIT_CHECKPOINT_TRANSIT_KEY',
      'pam-audit-checkpoint',
    );
    this.alertWebhookEnabled = Boolean(
      configService.get<string>('SECURITY_ALERT_WEBHOOK_URL'),
    );
    this.currentStatus = this.emptyStatus();

    if (!this.enabled) return;

    const configuredUrl = configService.getOrThrow<string>(
      'AUDIT_CHECKPOINT_URL',
    );
    const url = new URL(configuredUrl);

    if (url.protocol !== 'https:' || url.username || url.password || url.hash) {
      throw new Error(
        'AUDIT_CHECKPOINT_URL must be an HTTPS URL without credentials or fragment',
      );
    }

    this.systemId = this.readIdentitySetting(
      configService,
      'AUDIT_CHECKPOINT_SYSTEM_ID',
    );
    this.environmentId = this.readIdentitySetting(
      configService,
      'AUDIT_CHECKPOINT_ENVIRONMENT_ID',
    );
    this.chainId = configService.getOrThrow<string>(
      'AUDIT_CHECKPOINT_CHAIN_ID',
    );
    if (
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
        this.chainId,
      )
    ) {
      throw new Error('AUDIT_CHECKPOINT_CHAIN_ID must be a UUID');
    }

    const caPath = configService.getOrThrow<string>('AUDIT_CHECKPOINT_CA_PATH');
    const certPath = configService.getOrThrow<string>(
      'AUDIT_CHECKPOINT_CERT_PATH',
    );
    const keyPath = configService.getOrThrow<string>(
      'AUDIT_CHECKPOINT_KEY_PATH',
    );

    for (const path of [caPath, certPath, keyPath]) {
      if (!existsSync(path)) {
        throw new Error(`Audit checkpoint TLS file not found: ${path}`);
      }
    }

    this.checkpointUrl = url.toString();
    this.httpsAgent = new Agent({
      ca: readFileSync(caPath),
      cert: readFileSync(certPath),
      key: readFileSync(keyPath),
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
      maxSockets: 2,
    });
  }

  async onModuleInit(): Promise<void> {
    if (!this.enabled) return;

    await this.loadPersistentState();
    this.schedule(0);
  }

  onModuleDestroy(): void {
    this.shuttingDown = true;
    if (this.timer) clearTimeout(this.timer);
    this.httpsAgent?.destroy();
  }

  status(): AuditCheckpointStatus {
    return { ...this.currentStatus };
  }

  async createAndSend(force = false): Promise<AuditCheckpointStatus> {
    if (
      !this.enabled ||
      !this.checkpointUrl ||
      !this.httpsAgent ||
      !this.systemId ||
      !this.environmentId ||
      !this.chainId
    ) {
      throw new ServiceUnavailableException(
        'Удалённые контрольные точки аудита не настроены',
      );
    }

    if (this.sending) {
      throw new ServiceUnavailableException(
        'Отправка контрольной точки уже выполняется',
      );
    }

    this.sending = true;
    const attemptedAt = new Date();

    try {
      const rows = await this.dataSource.query<AuditChainHead[]>(
        `SELECT id::text AS last_event_id,
                encode(entry_hash, 'hex') AS last_hash,
                hash_schema_version
           FROM audit_logs
          ORDER BY id DESC
          LIMIT 1`,
      );
      const head = rows[0];

      if (
        !head ||
        (!force && head.last_event_id === this.currentStatus.lastEventId)
      ) {
        await this.recordNoopAttempt(attemptedAt);
        return this.status();
      }

      const payload: AuditCheckpointPayloadV2 = {
        checkpointVersion: AUDIT_CHECKPOINT_PROTOCOL_VERSION,
        systemId: this.systemId,
        environmentId: this.environmentId,
        chainId: this.chainId,
        lastEventId: head.last_event_id,
        lastHash: head.last_hash.toLowerCase(),
        hashSchemaVersion: Number(head.hash_schema_version),
        timestamp: attemptedAt.toISOString(),
      };
      const canonical = canonicalizeAuditCheckpoint(payload);
      const signed = await this.vaultService.signAuditCheckpoint(
        canonical,
        this.transitKey,
        this.transitMount,
      );

      await firstValueFrom(
        this.httpService.post(
          this.checkpointUrl,
          {
            payload,
            signature: signed.signature,
            keyVersion: signed.keyVersion,
          },
          {
            httpsAgent: this.httpsAgent,
            headers: { 'Content-Type': 'application/json' },
            maxRedirects: 0,
            timeout: this.requestTimeoutMs,
            maxBodyLength: 16 * 1024,
            maxContentLength: 16 * 1024,
          },
        ),
      );

      await this.recordSuccessfulAttempt(attemptedAt, head.last_event_id);
      return this.status();
    } catch (error: unknown) {
      const errorMessage = this.safeErrorMessage(error);
      try {
        await this.recordFailedAttempt(attemptedAt, errorMessage);
      } catch (stateError: unknown) {
        this.logger.error(
          `Audit checkpoint failure state could not be persisted: ${this.safeErrorMessage(stateError)}`,
        );
      }
      this.logger.error('Remote audit checkpoint delivery failed');
      throw new ServiceUnavailableException(
        'Не удалось сохранить удалённую контрольную точку аудита',
      );
    } finally {
      this.sending = false;
    }
  }

  private async loadPersistentState(): Promise<void> {
    const state = await this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(AuditCheckpointDeliveryState);
      let current = await repository.findOneBy({ id: 1 });
      if (!current) {
        current = repository.create(this.newState());
        await repository.save(current);
      }
      return current;
    });
    this.updateCachedStatus(state);
  }

  private async recordSuccessfulAttempt(
    attemptedAt: Date,
    eventId: string | null,
  ): Promise<void> {
    const state = await this.dataSource.transaction(async (manager) => {
      const current = await this.lockState(manager);
      current.lastAttemptAt = attemptedAt;
      current.lastSuccessAt = attemptedAt;
      current.confirmedEventId = eventId;
      current.consecutiveFailures = 0;
      current.firstFailureAt = null;
      current.nextAttemptAt = new Date(attemptedAt.getTime() + this.intervalMs);
      current.lastError = null;

      if (current.activeAlertId) {
        const alerts = manager.getRepository(SecurityAlert);
        const alert = await alerts.findOneBy({ id: current.activeAlertId });
        if (alert && alert.status !== 'RESOLVED') {
          alert.status = 'RESOLVED';
          alert.resolvedAt = attemptedAt;
          alert.lastOccurredAt = attemptedAt;
          alert.message = 'Доставка контрольных точек аудита восстановлена';
          await alerts.save(alert);
          if (this.alertWebhookEnabled) {
            await this.enqueueAlert(manager, alert.id, attemptedAt);
          }
        }
        current.activeAlertId = null;
      }

      return manager.getRepository(AuditCheckpointDeliveryState).save(current);
    });
    this.updateCachedStatus(state);
  }

  private async recordNoopAttempt(attemptedAt: Date): Promise<void> {
    const state = await this.dataSource.transaction(async (manager) => {
      const current = await this.lockState(manager);
      current.lastAttemptAt = attemptedAt;
      current.nextAttemptAt = new Date(attemptedAt.getTime() + this.intervalMs);
      return manager.getRepository(AuditCheckpointDeliveryState).save(current);
    });
    this.updateCachedStatus(state);
  }

  private async recordFailedAttempt(
    attemptedAt: Date,
    errorMessage: string,
  ): Promise<void> {
    const state = await this.dataSource.transaction(async (manager) => {
      const current = await this.lockState(manager);
      current.lastAttemptAt = attemptedAt;
      current.consecutiveFailures += 1;
      current.firstFailureAt ??= attemptedAt;
      current.lastError = errorMessage;
      current.nextAttemptAt = new Date(
        attemptedAt.getTime() +
          this.calculateBackoffMs(current.consecutiveFailures),
      );

      if (
        attemptedAt.getTime() - current.firstFailureAt.getTime() >=
        this.alertAfterMs
      ) {
        const alerts = manager.getRepository(SecurityAlert);
        let alert = current.activeAlertId
          ? await alerts.findOneBy({ id: current.activeAlertId })
          : null;

        if (!alert || alert.status === 'RESOLVED') {
          alert = await alerts.save(
            alerts.create({
              correlationId: randomUUID(),
              auditLogId: null,
              eventType: 'AUDIT_CHECKPOINT_DELIVERY_FAILED',
              severity: 'ERROR',
              actorUsername: 'system',
              objectName: this.systemId ?? null,
              message: errorMessage,
              status: 'OPEN',
              deduplicationKey: this.checkpointAlertKey(),
              occurrenceCount: 1,
              lastOccurredAt: attemptedAt,
              resolvedAt: null,
              acknowledgedAt: null,
              acknowledgedBy: null,
            }),
          );
          current.activeAlertId = alert.id;
          if (this.alertWebhookEnabled) {
            await this.enqueueAlert(manager, alert.id, attemptedAt);
          }
        } else {
          alert.occurrenceCount += 1;
          alert.lastOccurredAt = attemptedAt;
          alert.message = errorMessage;
          await alerts.save(alert);
        }
      }

      return manager.getRepository(AuditCheckpointDeliveryState).save(current);
    });
    this.updateCachedStatus(state);
  }

  private async lockState(
    manager: EntityManager,
  ): Promise<AuditCheckpointDeliveryState> {
    const repository = manager.getRepository(AuditCheckpointDeliveryState);
    const state = await repository.findOne({
      where: { id: 1 },
      lock: { mode: 'pessimistic_write' },
    });
    if (!state) {
      throw new Error('Audit checkpoint delivery state is not initialized');
    }
    return state;
  }

  private async enqueueAlert(
    manager: EntityManager,
    alertId: string,
    now: Date,
  ): Promise<void> {
    const outbox = manager.getRepository(NotificationOutbox);
    await outbox.save(
      outbox.create({
        alertId,
        destination: 'WEBHOOK',
        status: 'PENDING',
        attemptCount: 0,
        nextAttemptAt: now,
        deliveredAt: null,
        lastError: null,
      }),
    );
  }

  private schedule(delayMs: number): void {
    if (this.shuttingDown || !this.enabled) return;
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(
      () => {
        this.timer = undefined;
        void this.runScheduledAttempt();
      },
      Math.max(0, delayMs),
    );
    this.timer.unref();
  }

  private async runScheduledAttempt(): Promise<void> {
    try {
      await this.createAndSend();
    } catch {
      // Failure details are persisted and exposed through status/alerts.
    } finally {
      const next = this.currentStatus.nextAttemptAt
        ? new Date(this.currentStatus.nextAttemptAt).getTime() - Date.now()
        : this.intervalMs;
      this.schedule(Math.max(1_000, next));
    }
  }

  private calculateBackoffMs(failureCount: number): number {
    const exponential = Math.min(
      this.maximumBackoffMs,
      this.intervalMs * 2 ** Math.min(10, Math.max(0, failureCount - 1)),
    );
    return Math.round(exponential * (0.9 + Math.random() * 0.2));
  }

  private updateCachedStatus(state: AuditCheckpointDeliveryState): void {
    this.currentStatus = {
      enabled: this.enabled,
      lastEventId: state.confirmedEventId,
      lastAttemptAt: state.lastAttemptAt?.toISOString() ?? null,
      lastDeliveredAt: state.lastSuccessAt?.toISOString() ?? null,
      nextAttemptAt: state.nextAttemptAt?.toISOString() ?? null,
      consecutiveFailures: state.consecutiveFailures,
      alertOpen: Boolean(state.activeAlertId),
      lastError: state.lastError,
    };
  }

  private emptyStatus(): AuditCheckpointStatus {
    return {
      enabled: this.enabled,
      lastEventId: null,
      lastAttemptAt: null,
      lastDeliveredAt: null,
      nextAttemptAt: null,
      consecutiveFailures: 0,
      alertOpen: false,
      lastError: null,
    };
  }

  private newState(): Partial<AuditCheckpointDeliveryState> {
    return {
      id: 1,
      consecutiveFailures: 0,
      lastAttemptAt: null,
      lastSuccessAt: null,
      confirmedEventId: null,
      firstFailureAt: null,
      nextAttemptAt: null,
      lastError: null,
      activeAlertId: null,
    };
  }

  private checkpointAlertKey(): string {
    const identity = `${this.systemId}:${this.environmentId}:${this.chainId}`;
    const digest = createHash('sha256').update(identity).digest('hex');
    return `audit-checkpoint-delivery:${digest}`;
  }

  private safeErrorMessage(error: unknown): string {
    const message = error instanceof Error ? error.message : 'Unknown error';
    return message.replace(/\s+/g, ' ').trim().slice(0, 500) || 'Unknown error';
  }

  private readIdentitySetting(
    configService: ConfigService,
    name: string,
  ): string {
    const value = configService.getOrThrow<string>(name).trim();
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(value)) {
      throw new Error(`${name} must contain 1-64 safe identifier characters`);
    }
    return value;
  }

  private readNumberSetting(
    configService: ConfigService,
    name: string,
    fallback: number,
    minimum: number,
    maximum = Number.MAX_SAFE_INTEGER,
  ): number {
    const value = Number(configService.get<string>(name, String(fallback)));
    if (!Number.isFinite(value) || value < minimum || value > maximum) {
      throw new Error(`${name} must be between ${minimum} and ${maximum}`);
    }
    return value;
  }
}
