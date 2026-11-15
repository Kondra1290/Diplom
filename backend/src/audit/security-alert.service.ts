import { existsSync, readFileSync } from 'node:fs';
import { Agent } from 'node:https';

import { HttpService } from '@nestjs/axios';
import {
  Injectable,
  Logger,
  OnModuleDestroy,
  OnModuleInit,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { InjectRepository } from '@nestjs/typeorm';
import { LessThanOrEqual, Repository } from 'typeorm';
import { firstValueFrom } from 'rxjs';

import { NotificationOutbox, SecurityAlert } from './security-alert.entity';

@Injectable()
export class SecurityAlertDispatcher implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(SecurityAlertDispatcher.name);
  private readonly webhookUrl?: string;
  private readonly httpsAgent?: Agent;
  private timer?: NodeJS.Timeout;
  private dispatching = false;

  constructor(
    @InjectRepository(NotificationOutbox)
    private readonly outbox: Repository<NotificationOutbox>,
    private readonly httpService: HttpService,
    configService: ConfigService,
  ) {
    const configured = configService.get<string>('SECURITY_ALERT_WEBHOOK_URL');
    if (!configured) return;

    const url = new URL(configured);
    if (url.protocol !== 'https:' || url.username || url.password || url.hash) {
      throw new Error(
        'SECURITY_ALERT_WEBHOOK_URL must be an HTTPS URL without credentials or fragment',
      );
    }
    this.webhookUrl = url.toString();

    const caPath = configService.get<string>('SECURITY_ALERT_WEBHOOK_CA_PATH');
    if (caPath && !existsSync(caPath)) {
      throw new Error(`Security alert webhook CA not found: ${caPath}`);
    }
    this.httpsAgent = new Agent({
      ca: caPath ? readFileSync(caPath) : undefined,
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
    });
  }

  onModuleInit(): void {
    if (!this.webhookUrl) return;
    setImmediate(() => void this.dispatch().catch(() => undefined));
    this.timer = setInterval(
      () => void this.dispatch().catch(() => undefined),
      15_000,
    );
    this.timer.unref();
  }

  onModuleDestroy(): void {
    if (this.timer) clearInterval(this.timer);
    this.httpsAgent?.destroy();
  }

  private async dispatch(): Promise<void> {
    if (this.dispatching || !this.webhookUrl) return;
    this.dispatching = true;
    try {
      const jobs = await this.outbox.find({
        where: {
          status: 'PENDING',
          nextAttemptAt: LessThanOrEqual(new Date()),
        },
        order: { createdAt: 'ASC' },
        take: 20,
      });
      for (const job of jobs) {
        try {
          await firstValueFrom(
            this.httpService.post(
              this.webhookUrl,
              {
                id: job.alert.id,
                correlationId: job.alert.correlationId,
                eventType: job.alert.eventType,
                severity: job.alert.severity,
                actorUsername: job.alert.actorUsername,
                objectName: job.alert.objectName,
                message: job.alert.message,
                status: job.alert.status,
                occurrenceCount: job.alert.occurrenceCount,
                lastOccurredAt: job.alert.lastOccurredAt,
                resolvedAt: job.alert.resolvedAt,
                createdAt: job.alert.createdAt,
              },
              {
                httpsAgent: this.httpsAgent,
                maxRedirects: 0,
                timeout: 5_000,
                maxBodyLength: 32 * 1024,
              },
            ),
          );
          job.status = 'DELIVERED';
          job.deliveredAt = new Date();
          job.lastError = null;
        } catch (error: unknown) {
          job.attemptCount += 1;
          job.lastError =
            error instanceof Error
              ? error.message.slice(0, 500)
              : 'Unknown webhook error';
          if (job.attemptCount >= 5) {
            job.status = 'FAILED';
          } else {
            job.nextAttemptAt = new Date(
              Date.now() + Math.min(300, 15 * 2 ** job.attemptCount) * 1000,
            );
          }
          this.logger.warn('Security alert webhook delivery failed');
        }
        await this.outbox.save(job);
      }
    } finally {
      this.dispatching = false;
    }
  }
}

@Injectable()
export class SecurityAlertService {
  constructor(
    @InjectRepository(SecurityAlert)
    private readonly alerts: Repository<SecurityAlert>,
  ) {}

  list(): Promise<SecurityAlert[]> {
    return this.alerts.find({ order: { createdAt: 'DESC' }, take: 200 });
  }

  async acknowledge(id: string, username: string): Promise<SecurityAlert> {
    const alert = await this.alerts.findOneByOrFail({ id });
    if (alert.status === 'OPEN') {
      alert.status = 'ACKNOWLEDGED';
      alert.acknowledgedAt = new Date();
      alert.acknowledgedBy = username;
      await this.alerts.save(alert);
    }
    return alert;
  }
}
