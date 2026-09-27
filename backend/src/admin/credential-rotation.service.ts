import { randomBytes, randomUUID } from 'node:crypto';

import {
  BadRequestException,
  ConflictException,
  HttpException,
  Injectable,
  NotFoundException,
  OnModuleDestroy,
  OnModuleInit,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { DataSource, In } from 'typeorm';

import { AccessSessionService } from '../access/access-session.service';
import { DemoResourceConnectorService } from '../access/demo-resource-connector.service';
import { DemoResourceDependencyAdapterService } from '../access/demo-resource-dependency-adapter.service';
import { GrafanaConnectorService } from '../access/grafana-connector.service';
import { PostgresResourceConnectorService } from '../access/postgres-resource-connector.service';
import {
  asConnectorType,
  CONNECTOR_CONTRACTS,
} from '../access/resource-connector-contract';
import {
  scrubCredentialSecret,
  SensitiveCredential,
} from '../access/sensitive-credential';
import { AuditService } from '../audit/audit.service';
import { VaultRotationService } from '../integrations/vault-rotation.service';
import { LdapUserIdentity } from '../ldap/ldap.service';
import { CredentialReference } from '../resources/credential-reference.entity';
import { ManagedAccountDependency } from '../resources/managed-account-dependency.entity';
import { Resource } from '../resources/resource.entity';
import {
  CredentialRotationJob,
  CredentialRotationRecoveryItem,
  CredentialRotationStatus,
} from './credential-rotation.entity';

interface RotationContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
  confirmPrivileged?: boolean;
}

interface RotationItem {
  path: string;
  stagedPath: string;
  current: SensitiveCredential;
  replacement: SensitiveCredential;
  previousVersion: number;
  newVersion?: number;
  targetChanged: boolean;
  vaultCommitted: boolean;
  stagedWritten: boolean;
}

export interface CredentialRotationSummary {
  id: string;
  resourceCode: string;
  supported: boolean;
  automatic: boolean;
  configured: boolean;
  status: CredentialRotationStatus | 'NEVER';
  actorUsername: string | null;
  startedAt: Date | null;
  completedAt: Date | null;
  message: string | null;
  phase: string;
  accountType: string;
  rotationEnabled: boolean;
  nextRotationAt: Date | null;
  verificationStatus: string;
  lastVerifiedAt: Date | null;
}

@Injectable()
export class CredentialRotationService
  implements OnModuleInit, OnModuleDestroy
{
  private readonly automaticRotationEnabled: boolean;
  private readonly automaticRotationIntervalMs: number;
  private readonly automaticRecoveryEnabled: boolean;
  private readonly maximumRecoveryAttempts: number;
  private readonly credentialVerificationEnabled: boolean;
  private readonly maintenanceIntervalMs = 60 * 60 * 1000;
  private automaticRotationTimer?: NodeJS.Timeout;
  private maintenanceRunning = false;

  constructor(
    configService: ConfigService,
    private readonly dataSource: DataSource,
    private readonly vaultRotationService: VaultRotationService,
    private readonly accessSessionService: AccessSessionService,
    private readonly demoConnector: DemoResourceConnectorService,
    private readonly grafanaConnector: GrafanaConnectorService,
    private readonly postgresConnector: PostgresResourceConnectorService,
    private readonly demoDependencyAdapter: DemoResourceDependencyAdapterService,
    private readonly auditService: AuditService,
  ) {
    this.automaticRotationEnabled =
      configService.get<string>('CREDENTIAL_ROTATION_AUTOMATIC_ENABLED') ===
      'true';
    this.automaticRotationIntervalMs =
      Number(
        configService.get<string>('CREDENTIAL_ROTATION_INTERVAL_HOURS', '24'),
      ) *
      60 *
      60 *
      1000;
    this.automaticRecoveryEnabled =
      configService.get<string>('CREDENTIAL_ROTATION_AUTO_RECOVERY_ENABLED') !==
      'false';
    this.maximumRecoveryAttempts = Number(
      configService.get<string>(
        'CREDENTIAL_ROTATION_MAX_RECOVERY_ATTEMPTS',
        '3',
      ),
    );
    this.credentialVerificationEnabled =
      configService.get<string>('CREDENTIAL_VERIFICATION_ENABLED') !== 'false';

    if (
      !Number.isFinite(this.automaticRotationIntervalMs) ||
      this.automaticRotationIntervalMs < 60 * 60 * 1000
    ) {
      throw new Error(
        'CREDENTIAL_ROTATION_INTERVAL_HOURS must be at least 1 hour',
      );
    }

    if (
      !Number.isInteger(this.maximumRecoveryAttempts) ||
      this.maximumRecoveryAttempts < 1 ||
      this.maximumRecoveryAttempts > 100
    ) {
      throw new Error(
        'CREDENTIAL_ROTATION_MAX_RECOVERY_ATTEMPTS must be an integer between 1 and 100',
      );
    }
  }

  async onModuleInit(): Promise<void> {
    const repository = this.dataSource.getRepository(CredentialRotationJob);
    const interrupted = await repository.find({
      where: { status: 'RUNNING' },
    });

    for (const job of interrupted) {
      job.status = 'RECOVERY_REQUIRED';
      job.phase = 'OUT_OF_SYNC';
      job.errorCode = 'PROCESS_INTERRUPTED';
      job.message =
        'Backend был остановлен во время ротации; требуется проверка ресурса и Vault';
      job.completedAt = new Date();
      await repository.save(job);
    }

    if (this.automaticRecoveryEnabled) {
      await this.recoverPendingJobs();
    }

    if (
      this.automaticRotationEnabled ||
      this.automaticRecoveryEnabled ||
      this.credentialVerificationEnabled
    ) {
      this.automaticRotationTimer = setInterval(() => {
        void this.runAutomaticMaintenance();
      }, this.maintenanceIntervalMs);
      this.automaticRotationTimer.unref();
    }
  }

  onModuleDestroy(): void {
    if (this.automaticRotationTimer) {
      clearInterval(this.automaticRotationTimer);
    }
  }

  async list(): Promise<CredentialRotationSummary[]> {
    const [resources, references, dependencies] = await Promise.all([
      this.dataSource.getRepository(Resource).find({ order: { name: 'ASC' } }),
      this.dataSource.getRepository(CredentialReference).find(),
      this.dataSource.getRepository(ManagedAccountDependency).find({
        where: { enabled: true },
      }),
    ]);
    const jobs = await this.dataSource
      .getRepository(CredentialRotationJob)
      .find({ order: { startedAt: 'DESC' } });
    const latest = new Map<string, CredentialRotationJob>();
    const referencesById = new Map(references.map((item) => [item.id, item]));

    for (const job of jobs) {
      if (!latest.has(job.credentialReferenceId)) {
        latest.set(job.credentialReferenceId, job);
      }
    }

    return resources.map((resource) => {
      const reference = referencesById.get(resource.credentialReferenceId);

      if (!reference) {
        throw new Error(`Credential reference is missing for ${resource.code}`);
      }

      const job = latest.get(reference.id);

      const dependencyCount = dependencies.filter(
        (item) => item.credentialReferenceId === reference.id,
      ).length;
      return {
        id: job?.id ?? `never:${resource.code}`,
        resourceCode: resource.code,
        supported: this.isSupported(resource),
        automatic: this.isAutomaticallyRotatable(
          resource,
          reference,
          dependencyCount,
        ),
        configured: this.vaultRotationService.isConfigured(),
        status: job?.status ?? 'NEVER',
        actorUsername: job?.actorUsername ?? null,
        startedAt: job?.startedAt ?? null,
        completedAt: job?.completedAt ?? null,
        message: job?.message ?? null,
        phase: job?.phase ?? 'PREPARE',
        accountType: reference.accountType,
        rotationEnabled: reference.rotationEnabled,
        nextRotationAt: reference.nextRotationAt,
        verificationStatus: reference.verificationStatus,
        lastVerifiedAt: reference.lastVerifiedAt,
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

    if (!this.isSupported(resource)) {
      throw new ServiceUnavailableException(
        'Для данного типа ресурса ротация не поддерживается',
      );
    }

    if (
      this.isPrivilegedProfile(resource) &&
      context.confirmPrivileged !== true
    ) {
      throw new BadRequestException(
        'Ротация привилегированной учётной записи требует явного подтверждения',
      );
    }

    if (!this.vaultRotationService.isConfigured()) {
      throw new ServiceUnavailableException(
        'Роль Vault для ротации учётных данных не настроена',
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

    const dependencyRepository = this.dataSource.getRepository(
      ManagedAccountDependency,
    );
    const dependencies = await dependencyRepository.find({
      where: { credentialReferenceId: reference.id, enabled: true },
      order: { target: 'ASC' },
    });

    if (
      reference.accountType === 'SERVICE_DEPENDENT' &&
      (reference.dependencyMode !== 'REGISTERED' || dependencies.length === 0)
    ) {
      throw new ServiceUnavailableException(
        'Для зависимой учётной записи не зарегистрирован dependency adapter',
      );
    }

    if (
      dependencies.some(
        (dependency) =>
          !this.demoDependencyAdapter.supports(dependency.dependencyType),
      )
    ) {
      throw new ServiceUnavailableException(
        'Для зарегистрированной зависимости отсутствует исполняемый adapter',
      );
    }

    const unresolved = await jobRepository.findOne({
      where: {
        credentialReferenceId: reference.id,
        status: In([
          'RUNNING',
          'RECOVERY_REQUIRED',
          'MANUAL_RECOVERY_REQUIRED',
        ]),
      },
      order: { startedAt: 'DESC' },
    });

    if (unresolved?.status === 'RUNNING') {
      throw new ConflictException(
        'Ротация этой служебной учётной записи уже выполняется',
      );
    }

    if (unresolved) {
      throw new ConflictException(
        'Новая ротация запрещена до восстановления служебной учётной записи',
      );
    }

    resource.vaultMount = reference.vaultMount;
    resource.vaultPath = reference.vaultPath;
    const correlationId = randomUUID();
    const job = jobRepository.create({
      id: correlationId,
      resourceId: resource.id,
      resourceCode: resource.code,
      credentialReferenceId: reference.id,
      actorUsername: context.actor.username,
      status: 'RUNNING' as const,
      phase: 'PREPARE' as const,
      previousVaultVersion: null,
      newVaultVersion: null,
      errorCode: null,
      message: 'Ротация выполняется',
      resourceWasActive: resource.active,
      startedAt: new Date(),
      completedAt: null,
      lastRecoveryAttemptAt: null,
      recoveryAttempts: 0,
      recoveryContext: null,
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
    const changedDependencies: Array<{
      dependency: ManagedAccountDependency;
      item: RotationItem;
    }> = [];
    let vaultCommitCompleted = false;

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
        const item: RotationItem = {
          path,
          stagedPath: `rotation-pending/${correlationId}/${items.length}`,
          current,
          replacement: SensitiveCredential.consume(replacementSecret),
          previousVersion: versioned.version,
          targetChanged: false,
          vaultCommitted: false,
          stagedWritten: false,
        };
        items.push(item);

        job.recoveryContext = items.map((rotationItem) =>
          this.toRecoveryItem(rotationItem),
        );
        await jobRepository.save(job);
        await this.writeCredential(
          reference.vaultMount,
          item.stagedPath,
          item.replacement,
          0,
        );
        item.stagedWritten = true;
      }

      job.previousVaultVersion =
        items.length === 1 ? items[0].previousVersion : null;
      await jobRepository.save(job);

      for (const item of items) {
        await this.rotateTarget(resource, item.current, item.replacement);
        item.targetChanged = true;
      }
      job.phase = 'TARGET_CHANGED';
      await jobRepository.save(job);

      for (const item of items) {
        await this.verifyTarget(resource, item.replacement);
      }

      for (const dependency of dependencies) {
        const item = items[0];
        try {
          await this.demoDependencyAdapter.rotateCredential(
            dependency,
            item.current,
            item.replacement,
          );
          changedDependencies.push({ dependency, item });
          await this.demoDependencyAdapter.verifyCredential(
            dependency,
            item.replacement,
          );
          dependency.lastVerifiedAt = new Date();
          dependency.verificationStatus = 'OK';
          dependency.verificationError = null;
          await dependencyRepository.save(dependency);
          await this.auditService.record({
            correlationId,
            eventTypeCode: 'CREDENTIAL_DEPENDENCY_UPDATED',
            resultCode: 'SUCCESS',
            severityCode: 'INFO',
            actionCode: 'rotate_credential',
            objectTypeCode: 'TARGET_RESOURCE',
            actorUsername: context.actor.username,
            actorRole: context.actor.role,
            actorGroups: context.actor.groups,
            objectName: dependency.target,
            ipAddress: context.ipAddress,
            message: 'Зависимая конфигурация обновлена и проверена',
          });
        } catch (dependencyError: unknown) {
          dependency.lastVerifiedAt = new Date();
          dependency.verificationStatus = 'FAILED';
          dependency.verificationError = this.failureReason(dependencyError);
          await dependencyRepository.save(dependency).catch(() => undefined);
          await this.auditService
            .record({
              correlationId,
              eventTypeCode: 'CREDENTIAL_DEPENDENCY_UPDATE_FAILED',
              resultCode: 'ERROR',
              severityCode: 'ERROR',
              actionCode: 'rotate_credential',
              objectTypeCode: 'TARGET_RESOURCE',
              actorUsername: context.actor.username,
              actorRole: context.actor.role,
              actorGroups: context.actor.groups,
              objectName: dependency.target,
              ipAddress: context.ipAddress,
              message: 'Не удалось обновить зависимую конфигурацию',
            })
            .catch(() => undefined);
          throw dependencyError;
        }
      }
      job.phase = 'VERIFIED';
      await jobRepository.save(job);

      for (const item of items) {
        item.newVersion = await this.writeCredential(
          reference.vaultMount,
          item.path,
          item.replacement,
          item.previousVersion,
        );
        item.vaultCommitted = true;
      }

      vaultCommitCompleted = true;
      job.phase = 'VAULT_COMMITTED';
      await jobRepository.save(job);

      if (!(await this.cleanupStaged(reference.vaultMount, items))) {
        throw new ServiceUnavailableException(
          'Новый пароль применён, но временный секрет ротации не удалён',
        );
      }

      job.newVaultVersion = items.length === 1 ? items[0].newVersion! : null;
      job.recoveryContext = null;
      job.status = 'SUCCEEDED';
      job.phase = 'SUCCESS';
      job.message = 'Пароль изменён в ресурсе и обновлён в Vault';
      job.completedAt = new Date();
      await jobRepository.save(job);

      reference.lastRotationAt = job.completedAt;
      reference.nextRotationAt = reference.rotationEnabled
        ? new Date(
            job.completedAt.getTime() +
              (reference.rotationIntervalSeconds ||
                this.automaticRotationIntervalMs / 1000) *
                1000,
          )
        : null;
      reference.lastVerifiedAt = job.completedAt;
      reference.verificationStatus = 'OK';
      reference.verificationError = null;
      await referenceRepository.save(reference);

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
      const dependencyCount = await this.dataSource
        .getRepository(ManagedAccountDependency)
        .countBy({ credentialReferenceId: reference.id, enabled: true });
      return this.toSummary(job, true, true, reference, dependencyCount);
    } catch (error: unknown) {
      let recovered = !vaultCommitCompleted;

      if (!vaultCommitCompleted) {
        for (const { dependency, item } of [...changedDependencies].reverse()) {
          try {
            await this.demoDependencyAdapter.rotateCredential(
              dependency,
              item.replacement,
              item.current,
            );
            await this.demoDependencyAdapter.verifyCredential(
              dependency,
              item.current,
            );
          } catch {
            recovered = false;
          }
        }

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
      }

      if (
        recovered &&
        !(await this.cleanupStaged(reference.vaultMount, items))
      ) {
        recovered = false;
      }

      job.status = recovered ? 'FAILED' : 'RECOVERY_REQUIRED';
      job.phase = recovered ? 'ROLLED_BACK' : 'OUT_OF_SYNC';
      job.errorCode = this.errorCode(error);
      const failureReason = this.failureReason(error);
      job.message = recovered
        ? `Ротация не выполнена; прежний пароль сохранён. ${failureReason}`
        : 'Требуется автоматическое восстановление; ресурс оставлен отключённым';
      job.recoveryContext = recovered
        ? null
        : items.map((item) => this.toRecoveryItem(item));
      job.completedAt = new Date();
      await jobRepository.save(job).catch(() => undefined);

      reference.lastVerifiedAt = new Date();
      reference.verificationStatus = recovered ? 'FAILED' : 'OUT_OF_SYNC';
      reference.verificationError = recovered
        ? 'Ротация отклонена; подтверждён возврат к предыдущему секрету'
        : 'Согласованность целевого ресурса и Vault не подтверждена';
      await referenceRepository.save(reference).catch(() => undefined);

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

  async retryRecovery(
    jobId: string,
    context: RotationContext,
  ): Promise<CredentialRotationSummary> {
    const jobRepository = this.dataSource.getRepository(CredentialRotationJob);
    const job = await jobRepository.findOneBy({ id: jobId });

    if (!job) {
      throw new NotFoundException('Операция ротации не найдена');
    }

    if (
      job.status !== 'RECOVERY_REQUIRED' &&
      job.status !== 'MANUAL_RECOVERY_REQUIRED'
    ) {
      throw new ConflictException(
        'Для этой операции ручное восстановление не требуется',
      );
    }

    await this.recoverJob(job, context, true);

    const [resource, reference] = await Promise.all([
      this.dataSource.getRepository(Resource).findOneBy({ id: job.resourceId }),
      this.dataSource
        .getRepository(CredentialReference)
        .findOneBy({ id: job.credentialReferenceId }),
    ]);

    if (!resource || !reference) {
      throw new ServiceUnavailableException(
        'Ресурс или служебная учётная запись недоступны после восстановления',
      );
    }

    const dependencyCount = await this.dataSource
      .getRepository(ManagedAccountDependency)
      .countBy({ credentialReferenceId: reference.id, enabled: true });

    return this.toSummary(
      job,
      this.isSupported(resource),
      this.vaultRotationService.isConfigured(),
      reference,
      dependencyCount,
    );
  }

  private credentialPaths(
    resource: Resource,
    reference: CredentialReference,
  ): string[] {
    const normalizedVaultPath = reference.vaultPath.replace(/\/+$/, '');
    if (
      resource.connectorType === 'postgres_broker' &&
      resource.code === 'postgres-demo' &&
      normalizedVaultPath === 'postgres-demo'
    ) {
      return [`${normalizedVaultPath}/petrov`, `${normalizedVaultPath}/ivanov`];
    }

    return [reference.vaultPath];
  }

  private toRecoveryItem(item: RotationItem): CredentialRotationRecoveryItem {
    return {
      targetPath: item.path,
      stagedPath: item.stagedPath,
      previousVersion: item.previousVersion,
    };
  }

  private async cleanupStaged(
    mount: string,
    items: RotationItem[] | CredentialRotationRecoveryItem[],
  ): Promise<boolean> {
    let cleaned = true;

    for (const item of items) {
      if ('stagedWritten' in item && !item.stagedWritten) {
        continue;
      }

      try {
        await this.vaultRotationService.deleteCredential(
          mount,
          item.stagedPath,
        );
      } catch {
        cleaned = false;
      }
    }

    return cleaned;
  }

  async verifyManagedAccount(
    referenceId: string,
    context: RotationContext,
  ): Promise<{
    id: string;
    verificationStatus: string;
    lastVerifiedAt: Date;
    affectedResources: string[];
  }> {
    const referenceRepository =
      this.dataSource.getRepository(CredentialReference);
    const resourceRepository = this.dataSource.getRepository(Resource);
    const reference = await referenceRepository.findOneBy({
      id: referenceId,
      active: true,
    });

    if (!reference) {
      throw new NotFoundException('Служебная учётная запись не найдена');
    }

    const resources = (
      await resourceRepository.findBy({ credentialReferenceId: reference.id })
    ).filter((resource) => this.isSupported(resource));

    if (resources.length === 0) {
      throw new ServiceUnavailableException(
        'Нет ресурса с коннектором, поддерживающим проверку этой учётной записи',
      );
    }

    const verifiedAt = new Date();

    try {
      for (const resource of resources) {
        resource.vaultMount = reference.vaultMount;
        resource.vaultPath = reference.vaultPath;

        for (const path of this.credentialPaths(resource, reference)) {
          const versioned = await this.vaultRotationService.readCredential(
            reference.vaultMount,
            path,
          );
          const credential = SensitiveCredential.consume(versioned.secret);
          try {
            await this.verifyTarget(resource, credential);
          } finally {
            credential.dispose();
          }
        }
      }

      reference.lastVerifiedAt = verifiedAt;
      reference.verificationStatus = 'OK';
      reference.verificationError = null;
      await referenceRepository.save(reference);

      await this.auditService.record({
        correlationId: randomUUID(),
        eventTypeCode: 'MANAGED_ACCOUNT_VERIFIED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'verify_managed_account',
        objectTypeCode: 'SECRET_RESOURCE',
        actorUsername: context.actor.username,
        actorRole: context.actor.role,
        actorGroups: context.actor.groups,
        objectName: reference.label,
        ipAddress: context.ipAddress,
        message: 'Целевой ресурс принял текущий секрет Vault',
      });

      return {
        id: reference.id,
        verificationStatus: reference.verificationStatus,
        lastVerifiedAt: verifiedAt,
        affectedResources: resources.map((resource) => resource.code),
      };
    } catch {
      reference.lastVerifiedAt = verifiedAt;
      reference.verificationStatus = 'OUT_OF_SYNC';
      reference.verificationError =
        'Целевой ресурс не подтвердил текущий секрет Vault';
      await referenceRepository.save(reference).catch(() => undefined);

      for (const resource of resources) {
        if (resource.active) {
          resource.active = false;
          await resourceRepository.save(resource).catch(() => undefined);
        }
        await this.accessSessionService
          .closeResourceSessions(resource.code)
          .catch(() => undefined);
      }

      await this.auditService
        .record({
          correlationId: randomUUID(),
          eventTypeCode: 'MANAGED_ACCOUNT_OUT_OF_SYNC',
          resultCode: 'ERROR',
          severityCode: 'ERROR',
          actionCode: 'verify_managed_account',
          objectTypeCode: 'SECRET_RESOURCE',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          objectName: reference.label,
          ipAddress: context.ipAddress,
          message:
            'Ресурсы отключены: целевой пароль и секрет Vault могут различаться',
        })
        .catch(() => undefined);

      throw new ServiceUnavailableException(
        'Проверка учётной записи не выполнена; связанные ресурсы отключены',
      );
    }
  }

  private async runAutomaticMaintenance(): Promise<void> {
    if (this.maintenanceRunning) {
      return;
    }

    this.maintenanceRunning = true;

    try {
      if (this.automaticRecoveryEnabled) {
        await this.recoverPendingJobs();
      }

      const [resources, references, dependencies] = await Promise.all([
        this.dataSource.getRepository(Resource).find({
          where: { active: true },
          order: { code: 'ASC' },
        }),
        this.dataSource.getRepository(CredentialReference).find({
          where: { active: true },
        }),
        this.dataSource.getRepository(ManagedAccountDependency).find({
          where: { enabled: true },
        }),
      ]);
      const referencesById = new Map(references.map((item) => [item.id, item]));
      const verifiedReferences = new Set<string>();
      const actor: LdapUserIdentity = {
        username: 'system',
        displayName: 'System',
        role: 'admin',
        groups: ['system'],
        canManageSystem: true,
        canApproveAccess: false,
      };

      for (const resource of resources) {
        const reference = referencesById.get(resource.credentialReferenceId);
        if (!reference) {
          continue;
        }

        if (
          this.credentialVerificationEnabled &&
          !verifiedReferences.has(reference.id)
        ) {
          verifiedReferences.add(reference.id);
          try {
            await this.verifyManagedAccount(reference.id, { actor });
          } catch {
            continue;
          }
        }

        const dependencyCount = dependencies.filter(
          (item) => item.credentialReferenceId === reference.id,
        ).length;

        if (
          !this.automaticRotationEnabled ||
          !this.isAutomaticallyRotatable(
            resource,
            reference,
            dependencyCount,
          ) ||
          (reference.nextRotationAt &&
            reference.nextRotationAt.getTime() > Date.now())
        ) {
          continue;
        }

        const latestJob = await this.dataSource
          .getRepository(CredentialRotationJob)
          .findOne({
            where: { resourceId: resource.id },
            order: { startedAt: 'DESC' },
          });

        if (
          latestJob?.status === 'RECOVERY_REQUIRED' ||
          latestJob?.status === 'RUNNING' ||
          (latestJob?.startedAt &&
            Date.now() - latestJob.startedAt.getTime() <
              Math.min(
                reference.rotationIntervalSeconds * 1000,
                this.automaticRotationIntervalMs,
              ))
        ) {
          continue;
        }

        await this.rotate(resource.code, { actor }).catch(() => undefined);
      }
    } finally {
      this.maintenanceRunning = false;
    }
  }

  private async recoverPendingJobs(): Promise<void> {
    const jobRepository = this.dataSource.getRepository(CredentialRotationJob);
    const jobs = await jobRepository.find({
      where: { status: 'RECOVERY_REQUIRED' },
      order: { startedAt: 'ASC' },
    });

    for (const job of jobs) {
      if ((job.recoveryAttempts ?? 0) >= this.maximumRecoveryAttempts) {
        job.status = 'MANUAL_RECOVERY_REQUIRED';
        job.phase = 'OUT_OF_SYNC';
        job.message =
          'Лимит автоматических попыток исчерпан; требуется ручной повтор восстановления';
        await jobRepository.save(job);
        continue;
      }

      await this.recoverJob(job, undefined, false).catch(() => undefined);
    }
  }

  private async recoverJob(
    job: CredentialRotationJob,
    context: RotationContext | undefined,
    manual: boolean,
  ): Promise<void> {
    const jobRepository = this.dataSource.getRepository(CredentialRotationJob);
    const resource = await this.dataSource
      .getRepository(Resource)
      .findOneBy({ id: job.resourceId });
    const reference = await this.dataSource
      .getRepository(CredentialReference)
      .findOneBy({ id: job.credentialReferenceId, active: true });

    job.lastRecoveryAttemptAt = new Date();
    job.recoveryAttempts = (job.recoveryAttempts ?? 0) + 1;

    try {
      if (!resource || !reference || !this.isSupported(resource)) {
        throw new ServiceUnavailableException(
          'Ресурс или служебная учётная запись недоступны',
        );
      }

      resource.vaultMount = reference.vaultMount;
      resource.vaultPath = reference.vaultPath;
      const recoveryItems = job.recoveryContext?.length
        ? job.recoveryContext
        : this.credentialPaths(resource, reference).map((targetPath) => ({
            targetPath,
            stagedPath: '',
            previousVersion: 0,
          }));

      for (const recoveryItem of recoveryItems) {
        await this.reconcileCredential(
          resource,
          reference.vaultMount,
          recoveryItem,
        );
      }

      if (
        !(await this.cleanupStaged(
          reference.vaultMount,
          recoveryItems.filter((item) => item.stagedPath),
        ))
      ) {
        throw new ServiceUnavailableException(
          'Не удалось удалить временные секреты ротации',
        );
      }

      job.status = 'RECOVERED';
      job.phase = 'SUCCESS';
      job.message = manual
        ? 'Vault и целевой ресурс согласованы вручную'
        : 'Vault и целевой ресурс согласованы; ресурс восстановлен автоматически';
      job.completedAt = new Date();
      job.recoveryContext = null;
      await jobRepository.save(job);

      resource.active = job.resourceWasActive;
      await this.dataSource.getRepository(Resource).save(resource);

      reference.lastVerifiedAt = new Date();
      reference.verificationStatus = 'OK';
      reference.verificationError = null;
      await this.dataSource.getRepository(CredentialReference).save(reference);

      await this.auditService.record({
        correlationId: job.id,
        eventTypeCode: 'CREDENTIAL_ROTATION_RECOVERED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'rotate_credential',
        objectTypeCode: 'SECRET_RESOURCE',
        actorUsername: context?.actor.username ?? 'system',
        actorRole: context?.actor.role,
        actorGroups: context?.actor.groups,
        objectName: resource.code,
        ipAddress: context?.ipAddress,
        message: manual
          ? 'Ручное восстановление ротации выполнено'
          : 'Автоматическое восстановление ротации выполнено',
      });
    } catch (error: unknown) {
      const automaticLimitReached =
        !manual && job.recoveryAttempts >= this.maximumRecoveryAttempts;
      job.status =
        manual || automaticLimitReached
          ? 'MANUAL_RECOVERY_REQUIRED'
          : 'RECOVERY_REQUIRED';
      job.phase = 'OUT_OF_SYNC';
      job.message = manual
        ? 'Ручное восстановление не подтвердило согласованность Vault и ресурса'
        : automaticLimitReached
          ? 'Лимит автоматических попыток исчерпан; требуется ручной повтор восстановления'
          : 'Автоматическое восстановление не подтвердило согласованность Vault и ресурса';
      await jobRepository.save(job).catch(() => undefined);

      await this.auditService
        .record({
          correlationId: job.id,
          eventTypeCode: 'CREDENTIAL_ROTATION_FAILED',
          resultCode: 'ERROR',
          severityCode: 'ERROR',
          actionCode: 'rotate_credential',
          objectTypeCode: 'SECRET_RESOURCE',
          actorUsername: context?.actor.username ?? 'system',
          actorRole: context?.actor.role,
          actorGroups: context?.actor.groups,
          objectName: resource?.code ?? job.resourceCode,
          ipAddress: context?.ipAddress,
          message: job.message,
        })
        .catch(() => undefined);

      throw error;
    }
  }

  private async reconcileCredential(
    resource: Resource,
    mount: string,
    recoveryItem: CredentialRotationRecoveryItem,
  ): Promise<void> {
    const currentVersion = await this.vaultRotationService.readCredential(
      mount,
      recoveryItem.targetPath,
    );
    const current = SensitiveCredential.consume(currentVersion.secret);

    try {
      try {
        await this.verifyTarget(resource, current);
        return;
      } catch {
        if (!recoveryItem.stagedPath) {
          throw new ServiceUnavailableException(
            'Текущий секрет Vault не принят целевым ресурсом',
          );
        }
      }

      const stagedVersion = await this.vaultRotationService.readCredential(
        mount,
        recoveryItem.stagedPath,
      );
      const staged = SensitiveCredential.consume(stagedVersion.secret);

      try {
        await this.verifyTarget(resource, staged);
        await this.writeCredential(
          mount,
          recoveryItem.targetPath,
          staged,
          currentVersion.version,
        );
      } finally {
        staged.dispose();
      }
    } finally {
      current.dispose();
    }
  }

  private async verifyTarget(
    resource: Resource,
    credential: SensitiveCredential,
  ): Promise<void> {
    if (resource.connectorType === 'demo_cookie_proxy') {
      return this.demoConnector.verifyCredential(resource, credential);
    }

    if (resource.connectorType === 'grafana_basic_proxy') {
      return this.grafanaConnector.verifyCredential(resource, credential);
    }

    if (resource.connectorType === 'postgres_broker') {
      return this.postgresConnector.verifyCredential(resource, credential);
    }

    throw new ServiceUnavailableException(
      'Для данного типа ресурса восстановление не поддерживается',
    );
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

  private isSupported(resource: Resource): boolean {
    const connectorType = asConnectorType(resource.connectorType);

    return connectorType
      ? CONNECTOR_CONTRACTS[connectorType].supportsCredentialRotation
      : false;
  }

  private isAutomaticallyRotatable(
    resource: Resource,
    reference: CredentialReference,
    dependencyCount: number,
  ): boolean {
    if (
      !this.isSupported(resource) ||
      !reference.rotationEnabled ||
      reference.accountType === 'EMERGENCY' ||
      this.isPrivilegedProfile(resource)
    ) {
      return false;
    }

    return (
      reference.accountType !== 'SERVICE_DEPENDENT' ||
      (reference.dependencyMode === 'REGISTERED' && dependencyCount > 0)
    );
  }

  private isPrivilegedProfile(resource: Resource): boolean {
    return this.isPrivilegedResourceCode(resource.code);
  }

  private isPrivilegedResourceCode(code: string): boolean {
    return code === 'grafana-admin-test' || code === 'postgres-superuser-test';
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
    reference: CredentialReference,
    dependencyCount: number,
  ): CredentialRotationSummary {
    return {
      id: job.id,
      resourceCode: job.resourceCode,
      supported,
      automatic: Boolean(
        supported &&
        reference.rotationEnabled &&
        reference.accountType !== 'EMERGENCY' &&
        !this.isPrivilegedResourceCode(job.resourceCode) &&
        (reference.accountType !== 'SERVICE_DEPENDENT' ||
          (reference.dependencyMode === 'REGISTERED' && dependencyCount > 0)),
      ),
      configured,
      status: job.status,
      actorUsername: job.actorUsername,
      startedAt: job.startedAt,
      completedAt: job.completedAt,
      message: job.message,
      phase: job.phase,
      accountType: reference.accountType,
      rotationEnabled: reference.rotationEnabled,
      nextRotationAt: reference.nextRotationAt,
      verificationStatus: reference.verificationStatus,
      lastVerifiedAt: reference.lastVerifiedAt,
    };
  }
}
