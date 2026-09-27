import { randomBytes } from 'node:crypto';

import {
  Injectable,
  Logger,
  OnApplicationBootstrap,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { InjectRepository } from '@nestjs/typeorm';
import { In, Repository } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { CredentialSecret, VaultService } from '../integrations/vault.service';
import { LdapUserIdentity } from '../ldap/ldap.service';
import { Resource } from '../resources/resource.entity';
import { ResourceService } from '../resources/resource.service';
import { JitAccountLease } from './jit-account-lease.entity';
import { PostgresResourceConnectorService } from './postgres-resource-connector.service';
import {
  SensitiveCredential,
  scrubCredentialSecret,
} from './sensitive-credential';
import { PostgresSessionState } from './target-session-state';

@Injectable()
export class PostgresJitAccountService implements OnApplicationBootstrap {
  private readonly logger = new Logger(PostgresJitAccountService.name);
  private readonly managerVaultMount: string;
  private readonly managerVaultPath: string;

  constructor(
    @InjectRepository(JitAccountLease)
    private readonly repository: Repository<JitAccountLease>,
    private readonly resourceService: ResourceService,
    private readonly vaultService: VaultService,
    private readonly connector: PostgresResourceConnectorService,
    private readonly auditService: AuditService,
    configService: ConfigService,
  ) {
    this.managerVaultMount =
      configService.get<string>('POSTGRES_JIT_MANAGER_VAULT_MOUNT') ?? 'secret';
    this.managerVaultPath =
      configService.get<string>('POSTGRES_JIT_MANAGER_VAULT_PATH') ??
      'postgres-demo/jit-manager';
  }

  async onApplicationBootstrap(): Promise<void> {
    const stale = await this.repository.find({
      where: { status: In(['ACTIVE', 'ERROR']) },
    });
    for (const lease of stale) {
      await this.revoke(lease.id, true).catch((error: unknown) =>
        this.logger.error(
          `JIT recovery failed for ${lease.id}: ${error instanceof Error ? error.message : String(error)}`,
        ),
      );
    }
  }

  async create(
    correlationId: string,
    resource: Resource,
    identity: LdapUserIdentity,
  ): Promise<PostgresSessionState> {
    const normalizedOwner =
      identity.username
        .toLowerCase()
        .replace(/[^a-z0-9]/g, '')
        .slice(0, 20) || 'user';
    const identityMapped = resource.code === 'postgres-demo';
    const targetUsername = identityMapped
      ? identity.username.trim().toLowerCase()
      : `pm_jit_${normalizedOwner}_${randomBytes(8).toString('hex')}`;
    const expiresAt = new Date(
      Date.now() +
        Math.min(86_400, Math.max(60, resource.sessionTtlSeconds)) * 1000,
    );
    let rawSecret: CredentialSecret | undefined;
    let manager: SensitiveCredential | undefined;

    try {
      rawSecret = await this.vaultService.readSecret<CredentialSecret>(
        this.managerVaultPath,
        this.managerVaultMount,
      );
      manager = SensitiveCredential.consume(rawSecret);
      rawSecret = undefined;
      const created = identityMapped
        ? {
            session: await this.connector.createIdentityMappedSession(
              resource,
              identity.username,
              identity.groups,
              manager,
            ),
            inheritedRole: targetUsername,
          }
        : await this.connector.createDynamicSession(
            resource,
            identity.username,
            identity.groups,
            manager,
            targetUsername,
            expiresAt,
          );
      const lease = await this.repository.save({
        correlationId,
        resourceCode: resource.code,
        ownerUsername: identity.username,
        targetUsername,
        inheritedRole: created.inheritedRole,
        status: 'ACTIVE',
        expiresAt,
        revokedAt: null,
        lastError: null,
      });
      created.session.jitLeaseId = lease.id;
      await this.auditService.record({
        correlationId,
        eventTypeCode: 'JIT_ACCOUNT_CREATED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'manage_jit_account',
        actorUsername: identity.username,
        actorRole: identity.role,
        actorGroups: identity.groups,
        objectName: resource.code,
        message: identityMapped
          ? `Открыта сессия PostgreSQL с сопоставлением PAM-пользователя роли ${targetUsername}`
          : `Создана временная роль ${targetUsername} до ${expiresAt.toISOString()}`,
      });
      return created.session;
    } catch (error: unknown) {
      throw new ServiceUnavailableException(
        error instanceof Error
          ? `Не удалось создать динамическую учётную запись: ${error.message}`
          : 'Не удалось создать динамическую учётную запись',
      );
    } finally {
      scrubCredentialSecret(rawSecret);
      manager?.dispose();
    }
  }

  async revoke(leaseId: string, recovery = false): Promise<void> {
    const lease = await this.repository.findOneBy({ id: leaseId });
    if (!lease || lease.status === 'REVOKED' || lease.status === 'EXPIRED')
      return;
    const resource = await this.resourceService.findByCode(lease.resourceCode);
    let rawSecret: CredentialSecret | undefined;
    let manager: SensitiveCredential | undefined;
    try {
      rawSecret = await this.vaultService.readSecret<CredentialSecret>(
        this.managerVaultPath,
        this.managerVaultMount,
      );
      manager = SensitiveCredential.consume(rawSecret);
      rawSecret = undefined;
      if (lease.targetUsername.startsWith('pm_jit_')) {
        await this.connector.dropDynamicRole(
          resource,
          lease.targetUsername,
          manager,
        );
      } else {
        await this.connector.deactivateIdentityRole(
          resource,
          lease.targetUsername,
          manager,
        );
      }
      const status =
        lease.expiresAt.getTime() <= Date.now() ? 'EXPIRED' : 'REVOKED';
      await this.repository.update(
        { id: lease.id },
        { status, revokedAt: new Date(), lastError: null },
      );
      await this.auditService.record({
        correlationId: lease.correlationId,
        eventTypeCode: 'JIT_ACCOUNT_REVOKED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'manage_jit_account',
        actorUsername: recovery ? 'backend-recovery' : lease.ownerUsername,
        objectName: lease.resourceCode,
        message: lease.targetUsername.startsWith('pm_jit_')
          ? `Временная роль ${lease.targetUsername} удалена`
          : `Временные данные входа роли ${lease.targetUsername} удалены`,
      });
    } catch (error: unknown) {
      await this.repository.update(
        { id: lease.id },
        {
          status: 'ERROR',
          lastError:
            error instanceof Error
              ? error.message.slice(0, 1000)
              : 'Unknown cleanup error',
        },
      );
      throw error;
    } finally {
      scrubCredentialSecret(rawSecret);
      manager?.dispose();
    }
  }
}
