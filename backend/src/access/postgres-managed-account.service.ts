import { randomBytes, randomUUID } from 'node:crypto';

import { ForbiddenException, Injectable } from '@nestjs/common';
import { DataSource } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { VaultRotationService } from '../integrations/vault-rotation.service';
import { CredentialReference } from '../resources/credential-reference.entity';
import { ActivePostgresSession } from './postgres-session-operation.service';
import { PostgresResourceConnectorService } from './postgres-resource-connector.service';

export interface CreatedPostgresManagedAccount {
  id: string;
  username: string;
  label: string;
  privilegeProfile:
    'connect_only' | 'query_only' | 'developer' | 'delegated_admin';
}

export interface CreatePostgresManagedAccountInput {
  username: string;
  privilegeProfile:
    'connect_only' | 'query_only' | 'developer' | 'delegated_admin';
}

@Injectable()
export class PostgresManagedAccountService {
  constructor(
    private readonly dataSource: DataSource,
    private readonly connector: PostgresResourceConnectorService,
    private readonly vaultRotationService: VaultRotationService,
    private readonly auditService: AuditService,
  ) {}

  async create(
    session: ActivePostgresSession,
    actorUsername: string,
    input: CreatePostgresManagedAccountInput,
    ipAddress?: string,
  ): Promise<CreatedPostgresManagedAccount> {
    if (
      session.resource.code !== 'postgres-superuser-test' ||
      session.targetSession.databaseRole !== 'postgres'
    ) {
      throw new ForbiddenException(
        'Создание PostgreSQL-учётных записей разрешено только через postgres-superuser-test',
      );
    }

    const username = input.username.trim().toLowerCase();
    const id = randomUUID();
    const vaultMount = 'secret';
    const vaultPath = `postgres-demo/managed/${username}`;
    const label = `PostgreSQL — ${username}`;
    const passwordBuffer = randomBytes(36);
    let password = passwordBuffer.toString('base64url');
    let targetCreated = false;
    let vaultCreated = false;

    try {
      const repository = this.dataSource.getRepository(CredentialReference);
      const duplicate = await repository.findOne({
        where: [{ label }, { vaultMount, vaultPath }],
      });
      if (duplicate) {
        throw new ForbiddenException(
          'Управляемая PostgreSQL-учётная запись уже зарегистрирована',
        );
      }

      await this.connector.createManagedAccount(
        session.targetSession,
        username,
        password,
        input.privilegeProfile,
      );
      targetCreated = true;

      await this.vaultRotationService.writeCredential(
        vaultMount,
        vaultPath,
        { username, password },
        0,
      );
      vaultCreated = true;

      const reference = repository.create({
        id,
        label,
        vaultMount,
        vaultPath,
        ownerUsername: username,
        connectorType: 'postgres_broker',
        targetUrl: session.resource.targetUrl,
        active: true,
        accountType: 'SERVICE_SIMPLE',
        dependencyMode: 'NONE',
        rotationEnabled: false,
        rotationIntervalSeconds: 86_400,
        lastRotationAt: null,
        nextRotationAt: null,
        lastVerifiedAt: new Date(),
        verificationStatus: 'OK',
        verificationError: null,
      });
      await repository.save(reference);

      await this.auditService.record({
        correlationId: session.correlationId,
        sessionId: session.id,
        eventTypeCode: 'MANAGED_ACCOUNT_LIFECYCLE_UPDATED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'update_managed_account_lifecycle',
        objectTypeCode: 'TARGET_RESOURCE',
        actorUsername,
        objectName: username,
        ipAddress,
        message: `Создана управляемая PostgreSQL-роль с профилем ${input.privilegeProfile}`,
      });

      return { id, username, label, privilegeProfile: input.privilegeProfile };
    } catch (error: unknown) {
      if (vaultCreated) {
        await this.vaultRotationService
          .deleteCredential(vaultMount, vaultPath)
          .catch(() => undefined);
      }
      if (targetCreated) {
        await this.connector
          .dropManagedAccount(session.targetSession, username)
          .catch(() => undefined);
      }
      throw error;
    } finally {
      password = '';
      passwordBuffer.fill(0);
    }
  }
}
