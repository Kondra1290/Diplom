import { randomBytes, randomUUID } from 'node:crypto';

import {
  ConflictException,
  HttpException,
  Injectable,
  NotFoundException,
  OnModuleInit,
  ServiceUnavailableException,
} from '@nestjs/common';
import { DataSource } from 'typeorm';

import { AccessSessionService } from '../access/access-session.service';
import { DemoResourceConnectorService } from '../access/demo-resource-connector.service';
import { GrafanaConnectorService } from '../access/grafana-connector.service';
import { PostgresResourceConnectorService } from '../access/postgres-resource-connector.service';
import {
  scrubCredentialSecret,
  SensitiveCredential,
} from '../access/sensitive-credential';
import { AuditService } from '../audit/audit.service';
import { VaultRotationService } from '../integrations/vault-rotation.service';
import { LdapUserIdentity } from '../ldap/ldap.service';
import { CredentialReference } from '../resources/credential-reference.entity';
import { Resource } from '../resources/resource.entity';
import {
  CredentialRotationJob,
  CredentialRotationStatus,
} from './credential-rotation.entity';

interface RotationContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

interface RotationItem {
  path: string;
  current: SensitiveCredential;
  replacement: SensitiveCredential;
  previousVersion: number;
  newVersion?: number;
  targetChanged: boolean;
  vaultCommitted: boolean;
}

export interface CredentialRotationSummary {
  id: string;
  resourceCode: string;
  supported: boolean;
  configured: boolean;
  status: CredentialRotationStatus | 'NEVER';
  actorUsername: string | null;
  startedAt: Date | null;
  completedAt: Date | null;
  message: string | null;
}

@Injectable()
export class CredentialRotationService implements OnModuleInit {
  constructor(
    private readonly dataSource: DataSource,
    private readonly vaultRotationService: VaultRotationService,
    private readonly accessSessionService: AccessSessionService,
    private readonly demoConnector: DemoResourceConnectorService,
    private readonly grafanaConnector: GrafanaConnectorService,
    private readonly postgresConnector: PostgresResourceConnectorService,
    private readonly auditService: AuditService,
  ) {}

  async onModuleInit(): Promise<void> {
    const repository = this.dataSource.getRepository(CredentialRotationJob);
    const interrupted = await repository.find({
      where: { status: 'RUNNING' },
    });

    for (const job of interrupted) {
      job.status = 'RECOVERY_REQUIRED';
      job.errorCode = 'PROCESS_INTERRUPTED';
      job.message =
        'Backend был остановлен во время ротации; требуется проверка ресурса и Vault';
      job.completedAt = new Date();
      await repository.save(job);
    }
  }

  async list(): Promise<CredentialRotationSummary[]> {
    const resources = await this.dataSource.getRepository(Resource).find({
      order: { name: 'ASC' },
    });
    const jobs = await this.dataSource
      .getRepository(CredentialRotationJob)
      .find({ order: { startedAt: 'DESC' } });
    const latest = new Map<string, CredentialRotationJob>();

    for (const job of jobs) {
      if (!latest.has(job.resourceCode)) {
        latest.set(job.resourceCode, job);
      }
    }

    return resources.map((resource) => {
      const job = latest.get(resource.code);
      return {
        id: job?.id ?? `never:${resource.code}`,
        resourceCode: resource.code,
        supported: this.isSupported(resource.connectorType),
        configured: this.vaultRotationService.isConfigured(),
        status: job?.status ?? 'NEVER',
        actorUsername: job?.actorUsername ?? null,
        startedAt: job?.startedAt ?? null,
        completedAt: job?.completedAt ?? null,
        message: job?.message ?? null,
      };
    });
  }

  async rotate(
    code: string,
    context: RotationContext,
  ): Promise<CredentialRotationSummary> {
    const resourceRepository = this.dataSource.getRepository(Resource);
    const jobRepository = this.dataSource.getRepository(CredentialRotationJob);
    const referenceRepository =
      this.dataSource.getRepository(CredentialReference);
    const resource = await resourceRepository.findOneBy({ code });

    if (!resource) {
      throw new NotFoundException('Ресурс не найден');
    }

    if (!this.isSupported(resource.connectorType)) {
      throw new ServiceUnavailableException(
        'Для данного типа ресурса ротация не поддерживается',
      );
    }

    if (!this.vaultRotationService.isConfigured()) {
      throw new ServiceUnavailableException(
        'Роль Vault для ротации учётных данных не настроена',
      );
    }

    const running = await jobRepository.findOneBy({
      resourceId: resource.id,
      status: 'RUNNING',
    });

    if (running) {
      throw new ConflictException('Ротация этого ресурса уже выполняется');
    }

    const latestJob = await jobRepository.findOne({
      where: { resourceId: resource.id },
      order: { startedAt: 'DESC' },
    });

    if (latestJob?.status === 'RECOVERY_REQUIRED') {
      throw new ConflictException(
        'Новая ротация запрещена до ручного восстановления предыдущей операции',
      );
    }

    const reference = await referenceRepository.findOneBy({
      id: resource.credentialReferenceId,
      active: true,
    });

    if (!reference) {
      throw new ServiceUnavailableException(
        'Служебная учётная запись ресурса недоступна',
      );
    }

    resource.vaultMount = reference.vaultMount;
    resource.vaultPath = reference.vaultPath;
    const correlationId = randomUUID();
    const job = jobRepository.create({
      id: correlationId,
      resourceId: resource.id,
      resourceCode: resource.code,
      actorUsername: context.actor.username,
      status: 'RUNNING' as const,
      previousVaultVersion: null,
      newVaultVersion: null,
      errorCode: null,
      message: 'Ротация выполняется',
      resourceWasActive: resource.active,
      startedAt: new Date(),
      completedAt: null,
    });

    try {
      await jobRepository.save(job);
    } catch {
      throw new ConflictException('Ротация этого ресурса уже выполняется');
    }

    resource.active = false;
    await resourceRepository.save(resource);
    await this.accessSessionService.closeResourceSessions(resource.code);

    const items: RotationItem[] = [];

    try {
      await this.auditService.record({
        correlationId,
        eventTypeCode: 'CREDENTIAL_ROTATION_STARTED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'rotate_credential',
        objectTypeCode: 'SECRET_RESOURCE',
        actorUsername: context.actor.username,
        actorRole: context.actor.role,
        actorGroups: context.actor.groups,
        objectName: resource.code,
        ipAddress: context.ipAddress,
        message: 'Ротация служебной учётной записи начата',
      });

      for (const path of this.credentialPaths(resource, reference)) {
        const versioned = await this.vaultRotationService.readCredential(
          reference.vaultMount,
          path,
        );
        const current = SensitiveCredential.consume(versioned.secret);
        let generatedPassword = `${randomBytes(32).toString('base64url')}aA1!`;
        const replacementSecret = await current.withPlaintext((username) =>
          Promise.resolve({ username, password: generatedPassword }),
        );
        generatedPassword = '';
        items.push({
          path,
          current,
          replacement: SensitiveCredential.consume(replacementSecret),
          previousVersion: versioned.version,
          targetChanged: false,
          vaultCommitted: false,
        });
      }

      job.previousVaultVersion =
        items.length === 1 ? items[0].previousVersion : null;
      await jobRepository.save(job);

      for (const item of items) {
        await this.rotateTarget(resource, item.current, item.replacement);
        item.targetChanged = true;
      }

      for (const item of items) {
        item.newVersion = await this.writeCredential(
          reference.vaultMount,
          item.path,
          item.replacement,
          item.previousVersion,
        );
        item.vaultCommitted = true;
      }

      job.newVaultVersion = items.length === 1 ? items[0].newVersion! : null;
      job.status = 'SUCCEEDED';
      job.message = 'Пароль изменён в ресурсе и обновлён в Vault';
      job.completedAt = new Date();
      await jobRepository.save(job);

      await this.auditService.record({
        correlationId,
        eventTypeCode: 'CREDENTIAL_ROTATION_SUCCEEDED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'rotate_credential',
        objectTypeCode: 'SECRET_RESOURCE',
        actorUsername: context.actor.username,
        actorRole: context.actor.role,
        actorGroups: context.actor.groups,
        objectName: resource.code,
        ipAddress: context.ipAddress,
        message: 'Ротация служебной учётной записи завершена',
      });

      resource.active = job.resourceWasActive;
      await resourceRepository.save(resource);
      return this.toSummary(job, true, true);
    } catch (error: unknown) {
      let recovered = true;

      for (const item of [...items].reverse()) {
        if (!item.targetChanged) continue;

        try {
          await this.rotateTarget(resource, item.replacement, item.current);
        } catch {
          recovered = false;
        }
      }

      for (const item of [...items].reverse()) {
        if (!item.vaultCommitted || item.newVersion === undefined) continue;

        try {
          await this.writeCredential(
            reference.vaultMount,
            item.path,
            item.current,
            item.newVersion,
          );
        } catch {
          recovered = false;
        }
      }

      job.status = recovered ? 'FAILED' : 'RECOVERY_REQUIRED';
      job.errorCode = this.errorCode(error);
      const failureReason = this.failureReason(error);
      job.message = recovered
        ? `Ротация не выполнена; прежний пароль сохранён. ${failureReason}`
        : 'Требуется ручное восстановление; ресурс оставлен отключённым';
      job.completedAt = new Date();
      await jobRepository.save(job).catch(() => undefined);

      await this.auditService
        .record({
          correlationId,
          eventTypeCode: 'CREDENTIAL_ROTATION_FAILED',
          resultCode: 'ERROR',
          severityCode: recovered ? 'WARN' : 'ERROR',
          actionCode: 'rotate_credential',
          objectTypeCode: 'SECRET_RESOURCE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: resource.code,
          ipAddress: context.ipAddress,
          message: job.message,
        })
        .catch(() => undefined);

      if (recovered) {
        resource.active = job.resourceWasActive;
        await resourceRepository.save(resource).catch(() => undefined);
      }

      throw new ServiceUnavailableException(job.message);
    } finally {
      for (const item of items) {
        item.current.dispose();
        item.replacement.dispose();
      }
    }
  }

  private credentialPaths(
    resource: Resource,
    reference: CredentialReference,
  ): string[] {
    if (resource.connectorType === 'postgres_broker') {
      return [`${reference.vaultPath}/petrov`, `${reference.vaultPath}/ivanov`];
    }

    return [reference.vaultPath];
  }

  private async writeCredential(
    mount: string,
    path: string,
    credential: SensitiveCredential,
    expectedVersion: number,
  ): Promise<number> {
    return credential.withPlaintext(async (username, password) => {
      const secret = { username, password };
      try {
        return await this.vaultRotationService.writeCredential(
          mount,
          path,
          secret,
          expectedVersion,
        );
      } finally {
        scrubCredentialSecret(secret);
      }
    });
  }

  private async rotateTarget(
    resource: Resource,
    current: SensitiveCredential,
    replacement: SensitiveCredential,
  ): Promise<void> {
    if (resource.connectorType === 'demo_cookie_proxy') {
      return this.demoConnector.rotateCredential(
        resource,
        current,
        replacement,
      );
    }

    if (resource.connectorType === 'grafana_basic_proxy') {
      return this.grafanaConnector.rotateCredential(
        resource,
        current,
        replacement,
      );
    }

    if (resource.connectorType === 'postgres_broker') {
      return this.postgresConnector.rotateCredential(
        resource,
        current,
        replacement,
      );
    }

    throw new ServiceUnavailableException(
      'Для данного типа ресурса ротация не поддерживается',
    );
  }

  private isSupported(connectorType: string): boolean {
    return [
      'demo_cookie_proxy',
      'grafana_basic_proxy',
      'postgres_broker',
    ].includes(connectorType);
  }

  private errorCode(error: unknown): string {
    if (error instanceof ConflictException) return 'CONFLICT';
    if (error instanceof NotFoundException) return 'NOT_FOUND';
    return 'ROTATION_FAILED';
  }

  private failureReason(error: unknown): string {
    if (!(error instanceof HttpException)) {
      return 'Внутренняя ошибка коннектора.';
    }

    const response = error.getResponse();
    const responseMessage =
      typeof response === 'object' && response !== null && 'message' in response
        ? (response as { message?: unknown }).message
        : undefined;
    const message =
      typeof response === 'string'
        ? response
        : typeof responseMessage === 'string'
          ? responseMessage
          : Array.isArray(responseMessage)
            ? responseMessage
                .filter((item): item is string => typeof item === 'string')
                .join('; ')
            : error.message;

    return message.slice(0, 300);
  }

  private toSummary(
    job: CredentialRotationJob,
    supported: boolean,
    configured: boolean,
  ): CredentialRotationSummary {
    return {
      id: job.id,
      resourceCode: job.resourceCode,
      supported,
      configured,
      status: job.status,
      actorUsername: job.actorUsername,
      startedAt: job.startedAt,
      completedAt: job.completedAt,
      message: job.message,
    };
  }
}
