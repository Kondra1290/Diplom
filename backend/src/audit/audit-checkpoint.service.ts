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
import { DataSource } from 'typeorm';
import { firstValueFrom } from 'rxjs';

import { VaultService } from '../integrations/vault.service';

interface AuditChainHead {
  last_event_id: string;
  last_hash: string;
  hash_schema_version: number;
}

export interface AuditCheckpointStatus {
  enabled: boolean;
  lastEventId: string | null;
  lastDeliveredAt: string | null;
  lastError: string | null;
}

@Injectable()
export class AuditCheckpointService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(AuditCheckpointService.name);
  private readonly enabled: boolean;
  private readonly checkpointUrl?: string;
  private readonly intervalMs: number;
  private readonly transitMount: string;
  private readonly transitKey: string;
  private readonly httpsAgent?: Agent;
  private timer?: NodeJS.Timeout;
  private sending = false;
  private lastEventId: string | null = null;
  private lastDeliveredAt: string | null = null;
  private lastError: string | null = null;

  constructor(
    private readonly dataSource: DataSource,
    private readonly vaultService: VaultService,
    private readonly httpService: HttpService,
    configService: ConfigService,
  ) {
    this.enabled =
      configService.get<string>('AUDIT_CHECKPOINT_ENABLED', 'false') === 'true';
    this.intervalMs =
      Number(
        configService.get<string>('AUDIT_CHECKPOINT_INTERVAL_SECONDS', '300'),
      ) * 1000;
    this.transitMount = configService.get<string>(
      'AUDIT_CHECKPOINT_TRANSIT_MOUNT',
      'transit',
    );
    this.transitKey = configService.get<string>(
      'AUDIT_CHECKPOINT_TRANSIT_KEY',
      'pam-audit-checkpoint',
    );

    if (!this.enabled) return;

    if (!Number.isFinite(this.intervalMs) || this.intervalMs < 60_000) {
      throw new Error(
        'AUDIT_CHECKPOINT_INTERVAL_SECONDS must be at least 60 seconds',
      );
    }

    const configuredUrl = configService.getOrThrow<string>(
      'AUDIT_CHECKPOINT_URL',
    );
    const url = new URL(configuredUrl);

    if (url.protocol !== 'https:' || url.username || url.password || url.hash) {
      throw new Error(
        'AUDIT_CHECKPOINT_URL must be an HTTPS URL without credentials or fragment',
      );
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
    });
  }

  onModuleInit(): void {
    if (!this.enabled) return;

    setImmediate(() => void this.createAndSend().catch(() => undefined));
    this.timer = setInterval(() => {
      void this.createAndSend().catch(() => undefined);
    }, this.intervalMs);
    this.timer.unref();
  }

  onModuleDestroy(): void {
    if (this.timer) clearInterval(this.timer);
    this.httpsAgent?.destroy();
  }

  status(): AuditCheckpointStatus {
    return {
      enabled: this.enabled,
      lastEventId: this.lastEventId,
      lastDeliveredAt: this.lastDeliveredAt,
      lastError: this.lastError,
    };
  }

  async createAndSend(force = false): Promise<AuditCheckpointStatus> {
    if (!this.enabled || !this.checkpointUrl || !this.httpsAgent) {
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

      if (!head || (!force && head.last_event_id === this.lastEventId)) {
        return this.status();
      }

      const payload = {
        checkpointVersion: 1,
        lastEventId: head.last_event_id,
        lastHash: head.last_hash,
        hashSchemaVersion: Number(head.hash_schema_version),
        timestamp: new Date().toISOString(),
      };
      const canonical = Buffer.from(JSON.stringify(payload), 'utf8');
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
            maxBodyLength: 16 * 1024,
            maxContentLength: 16 * 1024,
          },
        ),
      );

      this.lastEventId = head.last_event_id;
      this.lastDeliveredAt = new Date().toISOString();
      this.lastError = null;
      return this.status();
    } catch (error: unknown) {
      this.lastError =
        error instanceof Error ? error.message.slice(0, 300) : 'Unknown error';
      this.logger.error('Remote audit checkpoint delivery failed');
      throw new ServiceUnavailableException(
        'Не удалось сохранить удалённую контрольную точку аудита',
      );
    } finally {
      this.sending = false;
    }
  }
}
