import { connect } from 'node:net';
import { performance } from 'node:perf_hooks';

import {
  Injectable,
  Logger,
  NotFoundException,
  OnModuleDestroy,
  OnModuleInit,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, Repository } from 'typeorm';

import { TargetMtlsHttpService } from '../access/target-mtls-http.service';
import { OpaService } from '../integrations/opa.service';
import { VaultService } from '../integrations/vault.service';
import { LdapService } from '../ldap/ldap.service';
import {
  ResourceService,
  ResourceSummary,
} from '../resources/resource.service';
import {
  classifyOperationalFailure,
  type OperationalFailure,
} from './operational-error';
import {
  type OperationalHealthStatus,
  ResourceHealthStatus,
} from './resource-health.entity';

export interface ComponentHealthSummary {
  code: string;
  name: string;
  status: 'HEALTHY' | 'UNAVAILABLE' | 'DISABLED';
  latencyMs: number | null;
  checkedAt: string;
  message: string;
}

export interface ResourceHealthSummary {
  resourceCode: string;
  resourceName: string;
  connectorType: string;
  targetUrl: string | null;
  configuredActive: boolean;
  status: OperationalHealthStatus;
  failureCode: string | null;
  message: string;
  latencyMs: number | null;
  checkedAt: string | null;
  lastSuccessAt: string | null;
  statusChangedAt: string | null;
  consecutiveFailures: number;
}

export interface DiagnosticsSummary {
  status: 'HEALTHY' | 'DEGRADED';
  checkedAt: string;
  components: ComponentHealthSummary[];
  resources: ResourceHealthSummary[];
}

interface ProbeResult {
  status: OperationalHealthStatus;
  failure?: OperationalFailure;
  latencyMs: number;
}

@Injectable()
export class DiagnosticsService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(DiagnosticsService.name);
  private readonly intervalMs: number;
  private readonly volatileStatuses = new Map<string, ResourceHealthStatus>();
  private timer?: NodeJS.Timeout;
  private refreshInFlight?: Promise<void>;
  private systemCache?: { expiresAt: number; value: ComponentHealthSummary[] };
  private healthStorageAvailable?: boolean;
  private healthStorageMessage = 'Хранилище результатов диагностики недоступно';

  constructor(
    @InjectRepository(ResourceHealthStatus)
    private readonly healthStatuses: Repository<ResourceHealthStatus>,
    private readonly dataSource: DataSource,
    private readonly resources: ResourceService,
    private readonly ldap: LdapService,
    private readonly opa: OpaService,
    private readonly vault: VaultService,
    private readonly targetHttp: TargetMtlsHttpService,
    private readonly config: ConfigService,
  ) {
    this.intervalMs = Math.max(
      15_000,
      Number(this.config.get<string>('RESOURCE_HEALTH_INTERVAL_MS') ?? 60_000),
    );
  }

  onModuleInit(): void {
    this.timer = setInterval(() => {
      void this.refreshAll().catch((error: unknown) =>
        this.logger.warn(
          `Background resource diagnostics failed: ${
            error instanceof Error ? error.message : String(error)
          }`,
        ),
      );
    }, this.intervalMs);
    this.timer.unref();
    setImmediate(() => void this.refreshAll().catch(() => undefined));
  }

  onModuleDestroy(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = undefined;
  }

  async summary(refresh = false): Promise<DiagnosticsSummary> {
    if (refresh) await this.refreshAll();
    const [systemComponents, resources, healthStorage] = await Promise.all([
      this.checkSystemComponents(refresh),
      this.resources.listAll(),
      this.readHealthStatuses(),
    ]);
    const components = [
      ...systemComponents,
      this.healthStorageComponent(healthStorage.available),
    ];
    const statusByCode = new Map(
      healthStorage.statuses.map((status) => [status.resourceCode, status]),
    );
    const resourceSummaries = resources.map((resource) =>
      this.toResourceSummary(resource, statusByCode.get(resource.code)),
    );
    return {
      status:
        components.every((item) =>
          ['HEALTHY', 'DISABLED'].includes(item.status),
        ) &&
        resourceSummaries.every((item) =>
          ['HEALTHY', 'DISABLED'].includes(item.status),
        )
          ? 'HEALTHY'
          : 'DEGRADED',
      checkedAt: new Date().toISOString(),
      components,
      resources: resourceSummaries,
    };
  }

  async refreshAll(): Promise<void> {
    if (this.refreshInFlight) return this.refreshInFlight;
    const operation = this.performRefreshAll().finally(() => {
      if (this.refreshInFlight === operation) this.refreshInFlight = undefined;
    });
    this.refreshInFlight = operation;
    return operation;
  }

  async refreshResource(code: string): Promise<ResourceHealthSummary> {
    const resource = (await this.resources.listAll()).find(
      (item) => item.code === code,
    );
    if (!resource) throw new NotFoundException('Ресурс не найден');
    const saved = await this.checkAndSave(resource);
    return this.toResourceSummary(resource, saved);
  }

  private async performRefreshAll(): Promise<void> {
    const resources = await this.resources.listAll();
    const concurrency = 4;
    for (let index = 0; index < resources.length; index += concurrency) {
      await Promise.all(
        resources
          .slice(index, index + concurrency)
          .map((resource) => this.checkAndSave(resource)),
      );
    }
  }

  private async checkAndSave(
    resource: ResourceSummary,
  ): Promise<ResourceHealthStatus> {
    const previous = await this.readHealthStatus(resource.code);
    const checkedAt = new Date();
    const result = resource.active
      ? await this.probeResource(resource)
      : { status: 'DISABLED' as const, latencyMs: 0 };
    const failures = result.failure
      ? (previous?.consecutiveFailures ?? 0) + 1
      : 0;
    const effectiveStatus =
      result.failure && failures === 1 ? 'DEGRADED' : result.status;
    const changed = previous?.status !== effectiveStatus;
    const status = this.healthStatuses.create({
      resourceCode: resource.code,
      status: effectiveStatus,
      failureCode: result.failure?.code ?? null,
      safeMessage:
        result.failure?.message ??
        (resource.active
          ? 'Ресурс отвечает на техническую проверку'
          : 'Ресурс отключён администратором'),
      latencyMs: result.latencyMs,
      checkedAt,
      lastSuccessAt: result.failure
        ? (previous?.lastSuccessAt ?? null)
        : checkedAt,
      statusChangedAt: changed
        ? checkedAt
        : (previous?.statusChangedAt ?? checkedAt),
      consecutiveFailures: failures,
    });
    return this.saveHealthStatus(status);
  }

  private async readHealthStatuses(): Promise<{
    statuses: ResourceHealthStatus[];
    available: boolean;
  }> {
    try {
      const persisted = await this.healthStatuses.find();
      this.markHealthStorageAvailable();
      const merged = new Map(
        persisted.map((status) => [status.resourceCode, status]),
      );
      for (const status of this.volatileStatuses.values()) {
        const stored = merged.get(status.resourceCode);
        if (!stored || stored.checkedAt < status.checkedAt) {
          merged.set(status.resourceCode, status);
        }
      }
      return { statuses: [...merged.values()], available: true };
    } catch (error: unknown) {
      this.markHealthStorageUnavailable(error);
      return {
        statuses: [...this.volatileStatuses.values()],
        available: false,
      };
    }
  }

  private async readHealthStatus(
    resourceCode: string,
  ): Promise<ResourceHealthStatus | undefined> {
    try {
      const status = await this.healthStatuses.findOneBy({ resourceCode });
      this.markHealthStorageAvailable();
      return status ?? this.volatileStatuses.get(resourceCode);
    } catch (error: unknown) {
      this.markHealthStorageUnavailable(error);
      return this.volatileStatuses.get(resourceCode);
    }
  }

  private async saveHealthStatus(
    status: ResourceHealthStatus,
  ): Promise<ResourceHealthStatus> {
    try {
      const saved = await this.healthStatuses.save(status);
      this.markHealthStorageAvailable();
      this.volatileStatuses.delete(status.resourceCode);
      return saved;
    } catch (error: unknown) {
      this.markHealthStorageUnavailable(error);
      this.volatileStatuses.set(status.resourceCode, status);
      return status;
    }
  }

  private markHealthStorageAvailable(): void {
    if (this.healthStorageAvailable === false) {
      this.logger.log('Operational diagnostics storage is available again');
    }
    this.healthStorageAvailable = true;
    this.healthStorageMessage = 'Хранилище результатов диагностики доступно';
  }

  private markHealthStorageUnavailable(error: unknown): void {
    if (this.healthStorageAvailable !== false) {
      this.logger.warn(
        'Operational diagnostics storage is unavailable; using volatile results',
      );
    }
    this.healthStorageAvailable = false;
    this.healthStorageMessage = this.isMissingHealthTable(error)
      ? 'Не применена миграция 075-operational-diagnostics; результаты временно хранятся в памяти'
      : 'Хранилище результатов диагностики недоступно; результаты временно хранятся в памяти';
  }

  private isMissingHealthTable(error: unknown): boolean {
    if (typeof error !== 'object' || error === null) return false;
    const candidate = error as {
      code?: unknown;
      message?: unknown;
      driverError?: { code?: unknown; message?: unknown };
    };
    const code = candidate.driverError?.code ?? candidate.code;
    const message = candidate.driverError?.message ?? candidate.message;
    return (
      code === '42P01' ||
      (typeof message === 'string' &&
        message.includes('resource_health_statuses') &&
        message.includes('does not exist'))
    );
  }

  private healthStorageComponent(available: boolean): ComponentHealthSummary {
    return {
      code: 'diagnostics-storage',
      name: 'Хранилище диагностики',
      status: available ? 'HEALTHY' : 'UNAVAILABLE',
      latencyMs: null,
      checkedAt: new Date().toISOString(),
      message: this.healthStorageMessage,
    };
  }

  private async probeResource(resource: ResourceSummary): Promise<ProbeResult> {
    const started = performance.now();
    try {
      if (!resource.targetUrl) throw new Error('Target URL is invalid');
      const target = new URL(resource.targetUrl);
      if (
        resource.connectorType === 'postgres_broker' ||
        resource.connectorType === 'ssh_broker'
      ) {
        const port = Number(
          target.port ||
            (resource.connectorType === 'postgres_broker' ? 5432 : 22),
        );
        this.assertTcpTargetAllowed(target, port);
        await this.probeTcp(target.hostname, port);
      } else if (resource.connectorType === 'mail_broker') {
        if (
          target.origin !== 'https://graph.microsoft.com' ||
          target.pathname.replace(/\/+$/, '') !== '/v1.0' ||
          target.username ||
          target.password ||
          target.search ||
          target.hash
        ) {
          throw new Error('Target URL is invalid for mail broker');
        }
        await fetch(target, {
          method: 'HEAD',
          headers: { accept: 'application/json' },
          signal: AbortSignal.timeout(5_000),
        });
      } else {
        await this.targetHttp.request(target, {
          method: 'GET',
          timeout: 5_000,
          responseType: 'text',
          maxContentLength: 64 * 1024,
          validateStatus: () => true,
          headers: { accept: 'text/html,application/json;q=0.9,*/*;q=0.1' },
        });
      }
      return {
        status: 'HEALTHY',
        latencyMs: Math.max(0, Math.round(performance.now() - started)),
      };
    } catch (error: unknown) {
      const failure = classifyOperationalFailure(error);
      return {
        status: this.statusForFailure(failure),
        failure,
        latencyMs: Math.max(0, Math.round(performance.now() - started)),
      };
    }
  }

  private probeTcp(host: string, port: number): Promise<void> {
    return new Promise((resolve, reject) => {
      const socket = connect({ host, port });
      const timer = setTimeout(() => {
        const error = Object.assign(new Error('Connection timed out'), {
          code: 'ETIMEDOUT',
        });
        socket.destroy(error);
      }, 5_000);
      socket.once('connect', () => {
        clearTimeout(timer);
        socket.destroy();
        resolve();
      });
      socket.once('error', (error) => {
        clearTimeout(timer);
        reject(error);
      });
    });
  }

  private assertTcpTargetAllowed(target: URL, port: number): void {
    const hostname = target.hostname.toLowerCase();
    const loopback = ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(
      hostname,
    );
    const authority = `${hostname}:${port}`;
    const allowed = new Set(
      (this.config.get<string>('ACCESS_TARGET_ALLOWLIST') ?? '')
        .split(',')
        .map((value) => value.trim().toLowerCase())
        .filter(Boolean),
    );
    if (!loopback && !allowed.has(authority)) {
      throw new Error('Target is absent from allowlist');
    }
  }

  private statusForFailure(
    failure: OperationalFailure,
  ): OperationalHealthStatus {
    const mapping: Record<string, OperationalHealthStatus> = {
      RESOURCE_UNREACHABLE: 'UNREACHABLE',
      RESOURCE_TIMEOUT: 'TIMEOUT',
      RESOURCE_TLS_FAILED: 'TLS_FAILED',
      RESOURCE_AUTH_FAILED: 'AUTH_FAILED',
      RESOURCE_CONFIGURATION_ERROR: 'CONFIGURATION_ERROR',
      CONNECTOR_FAILED: 'UNREACHABLE',
    };
    return mapping[failure.code] ?? 'UNREACHABLE';
  }

  private async checkSystemComponents(
    force: boolean,
  ): Promise<ComponentHealthSummary[]> {
    if (!force && this.systemCache && this.systemCache.expiresAt > Date.now()) {
      return this.systemCache.value;
    }
    const components = await Promise.all([
      this.component('backend', 'Backend', () => Promise.resolve()),
      this.component('postgresql', 'PostgreSQL', async () => {
        await this.dataSource.query('SELECT 1');
      }),
      this.component('ldap', 'OpenLDAP', () => this.ldap.checkHealth()),
      this.component('opa', 'OPA', () => this.opa.checkHealth()),
      this.component('vault', 'Vault', () => this.vault.checkHealth()),
      this.optionalPortComponent(
        'enrollment-agent',
        'Служба регистрации',
        Number(this.config.get<string>('ENROLLMENT_AGENT_PORT') ?? 0),
      ),
      this.optionalPortComponent(
        'trusted-device-mtls',
        'Контур доверенных рабочих мест',
        Number(this.config.get<string>('DEVICE_MTLS_PORT') ?? 0),
      ),
    ]);
    this.systemCache = { expiresAt: Date.now() + 10_000, value: components };
    return components;
  }

  private async optionalPortComponent(
    code: string,
    name: string,
    port: number,
  ): Promise<ComponentHealthSummary> {
    if (!Number.isInteger(port) || port <= 0) {
      return {
        code,
        name,
        status: 'DISABLED',
        latencyMs: null,
        checkedAt: new Date().toISOString(),
        message: 'Компонент отключён конфигурацией',
      };
    }
    return this.component(code, name, () => this.probeTcp('127.0.0.1', port));
  }

  private async component(
    code: string,
    name: string,
    check: () => Promise<void>,
  ): Promise<ComponentHealthSummary> {
    const started = performance.now();
    try {
      await check();
      return {
        code,
        name,
        status: 'HEALTHY',
        latencyMs: Math.round(performance.now() - started),
        checkedAt: new Date().toISOString(),
        message: 'Компонент доступен',
      };
    } catch {
      return {
        code,
        name,
        status: 'UNAVAILABLE',
        latencyMs: Math.round(performance.now() - started),
        checkedAt: new Date().toISOString(),
        message: 'Компонент не ответил на безопасную проверку',
      };
    }
  }

  private toResourceSummary(
    resource: ResourceSummary,
    health?: ResourceHealthStatus,
  ): ResourceHealthSummary {
    return {
      resourceCode: resource.code,
      resourceName: resource.name,
      connectorType: resource.connectorType,
      targetUrl: resource.targetUrl,
      configuredActive: resource.active,
      status: health?.status ?? (resource.active ? 'UNKNOWN' : 'DISABLED'),
      failureCode: health?.failureCode ?? null,
      message:
        health?.safeMessage ??
        (resource.active
          ? 'Техническая проверка ещё не выполнялась'
          : 'Ресурс отключён администратором'),
      latencyMs: health?.latencyMs ?? null,
      checkedAt: health?.checkedAt.toISOString() ?? null,
      lastSuccessAt: health?.lastSuccessAt?.toISOString() ?? null,
      statusChangedAt: health?.statusChangedAt?.toISOString() ?? null,
      consecutiveFailures: health?.consecutiveFailures ?? 0,
    };
  }
}
