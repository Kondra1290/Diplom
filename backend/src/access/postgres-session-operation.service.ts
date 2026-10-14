import { createHash } from 'node:crypto';

import { Injectable } from '@nestjs/common';

import { AccessRequestService } from './access-request.service';
import { ActiveAccessSession } from './access-session.service';
import {
  PostgresCatalogSummary,
  PostgresResourceConnectorService,
  PostgresSqlExecution,
  PostgresTableContent,
  PostgresTableSummary,
} from './postgres-resource-connector.service';
import { ResourceOperationService } from './resource-operation.service';
import { TargetSessionState } from './target-session-state';

export type ActivePostgresSession = ActiveAccessSession & {
  targetSession: Extract<TargetSessionState, { kind: 'postgres-client' }>;
};

@Injectable()
export class PostgresSessionOperationService {
  constructor(
    private readonly connector: PostgresResourceConnectorService,
    private readonly resourceOperations: ResourceOperationService,
    private readonly accessRequestService: AccessRequestService,
  ) {}

  listTables(
    session: ActivePostgresSession,
    username: string,
    ipAddress?: string,
  ): Promise<PostgresTableSummary[]> {
    return this.resourceOperations.run(
      session.correlationId,
      session.id,
      username,
      session.resource.code,
      'GET',
      'postgres.tables',
      ipAddress,
      () => this.connector.listTables(session.targetSession),
    );
  }

  listObjects(
    session: ActivePostgresSession,
    username: string,
    ipAddress?: string,
  ): Promise<PostgresCatalogSummary> {
    return this.resourceOperations.run(
      session.correlationId,
      session.id,
      username,
      session.resource.code,
      'GET',
      'postgres.objects',
      ipAddress,
      () => this.connector.listObjects(session.targetSession),
    );
  }

  async executeSql(
    session: ActivePostgresSession,
    username: string,
    sql: string,
    ipAddress?: string,
  ): Promise<PostgresSqlExecution> {
    const queryHash = createHash('sha256').update(sql, 'utf8').digest('hex');
    const startedAt = Date.now();
    const inferredCommand = this.resourceOperations.inferSqlCommand(sql);
    const readOnlyCommands = new Set([
      'SELECT',
      'SHOW',
      'FETCH',
      'MOVE',
      'VALUES',
      'TABLE',
    ]);

    try {
      const result = await this.connector.executeSql(
        session.targetSession,
        sql,
      );
      const commandSummary = (
        result.commands.join('+') || inferredCommand
      ).slice(0, 80);
      await this.resourceOperations.record(
        session.correlationId,
        session.id,
        username,
        session.resource.code,
        'POST',
        `postgres.sql.${commandSummary}.sha256:${queryHash.slice(0, 32)}`,
        ipAddress,
        'SUCCESS',
        Date.now() - startedAt,
        undefined,
        result.rowsAffected,
        result.mutating,
      );
      await this.accessRequestService.recordSessionActivity(
        session.correlationId,
        false,
      );
      return result;
    } catch (error: unknown) {
      await this.resourceOperations
        .record(
          session.correlationId,
          session.id,
          username,
          session.resource.code,
          'POST',
          `postgres.sql.${inferredCommand}.sha256:${queryHash.slice(0, 32)}`,
          ipAddress,
          'ERROR',
          Date.now() - startedAt,
          this.resourceOperations.readErrorStatus(error),
          undefined,
          !readOnlyCommands.has(inferredCommand),
        )
        .catch(() => undefined);
      await this.accessRequestService
        .recordSessionActivity(session.correlationId, true)
        .catch(() => undefined);
      throw error;
    }
  }

  readTable(
    session: ActivePostgresSession,
    username: string,
    table: string,
    ipAddress?: string,
  ): Promise<PostgresTableContent> {
    return this.resourceOperations.run(
      session.correlationId,
      session.id,
      username,
      session.resource.code,
      'GET',
      `postgres.table.${table}`,
      ipAddress,
      () => this.connector.readTable(session.targetSession, table),
    );
  }

  insertRow(
    session: ActivePostgresSession,
    username: string,
    table: string,
    values: unknown,
    ipAddress?: string,
  ): Promise<Record<string, unknown>> {
    return this.resourceOperations.run(
      session.correlationId,
      session.id,
      username,
      session.resource.code,
      'POST',
      `postgres.table.${table}`,
      ipAddress,
      () => this.connector.insertRow(session.targetSession, table, values),
    );
  }

  updateRow(
    session: ActivePostgresSession,
    username: string,
    table: string,
    rowId: number,
    values: unknown,
    ipAddress?: string,
  ): Promise<Record<string, unknown>> {
    return this.resourceOperations.run(
      session.correlationId,
      session.id,
      username,
      session.resource.code,
      'PATCH',
      `postgres.table.${table}.${rowId}`,
      ipAddress,
      () =>
        this.connector.updateRow(session.targetSession, table, rowId, values),
    );
  }

  async deleteRow(
    session: ActivePostgresSession,
    username: string,
    table: string,
    rowId: number,
    ipAddress?: string,
  ): Promise<void> {
    await this.resourceOperations.run(
      session.correlationId,
      session.id,
      username,
      session.resource.code,
      'DELETE',
      `postgres.table.${table}.${rowId}`,
      ipAddress,
      () => this.connector.deleteRow(session.targetSession, table, rowId),
    );
  }
}
