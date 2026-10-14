import { HttpException, Injectable } from '@nestjs/common';

import { AuditService } from '../audit/audit.service';
import { AccessRequestService } from './access-request.service';

@Injectable()
export class ResourceOperationService {
  constructor(
    private readonly auditService: AuditService,
    private readonly accessRequestService: AccessRequestService,
  ) {}

  async run<T>(
    correlationId: string,
    sessionId: string,
    username: string,
    resourceCode: string,
    method: string,
    operation: string,
    ipAddress: string | undefined,
    execute: () => Promise<T>,
  ): Promise<T> {
    const startedAt = Date.now();
    try {
      const result = await execute();
      await this.record(
        correlationId,
        sessionId,
        username,
        resourceCode,
        method,
        operation,
        ipAddress,
        'SUCCESS',
        Date.now() - startedAt,
        this.readTargetStatus(result, method),
        this.readRowsAffected(result, method),
      );
      await this.accessRequestService.recordSessionActivity(
        correlationId,
        false,
      );
      return result;
    } catch (error: unknown) {
      await this.record(
        correlationId,
        sessionId,
        username,
        resourceCode,
        method,
        operation,
        ipAddress,
        'ERROR',
        Date.now() - startedAt,
        this.readErrorStatus(error),
      ).catch(() => undefined);
      await this.accessRequestService
        .recordSessionActivity(correlationId, true)
        .catch(() => undefined);
      throw error;
    }
  }

  async record(
    correlationId: string,
    sessionId: string,
    username: string,
    resourceCode: string,
    method: string,
    operation: string,
    ipAddress?: string,
    resultCode: 'SUCCESS' | 'ERROR' = 'SUCCESS',
    durationMs?: number,
    targetStatus?: number,
    rowsAffected?: number,
    changesResourceOverride?: boolean,
  ): Promise<void> {
    const normalizedMethod = method.toUpperCase();
    const changesResource =
      changesResourceOverride ??
      ['POST', 'PUT', 'PATCH', 'DELETE'].includes(normalizedMethod);

    if (
      !changesResource &&
      operation !== 'postgres.tables' &&
      operation !== 'postgres.objects' &&
      !operation.startsWith('postgres.table.') &&
      !operation.startsWith('/api/')
    ) {
      return;
    }

    await this.auditService.record({
      correlationId,
      sessionId,
      eventTypeCode: changesResource
        ? 'TARGET_RESOURCE_CHANGED'
        : 'TARGET_RESOURCE_READ',
      resultCode,
      severityCode: resultCode === 'SUCCESS' ? 'INFO' : 'WARN',
      actionCode: 'use_resource_session',
      objectTypeCode: 'TARGET_RESOURCE',
      actorUsername: username,
      objectName: resourceCode,
      ipAddress,
      message: `${normalizedMethod} ${operation} ${resultCode}`.slice(0, 500),
      targetOperation: operation.slice(0, 255),
      targetStatus,
      durationMs,
      rowsAffected,
    });
  }

  inferSqlCommand(sql: string): string {
    const withoutLeadingComments = sql
      .replace(/^\s*(?:--[^\r\n]*(?:\r?\n|$)|\/\*[\s\S]*?\*\/\s*)*/u, '')
      .trimStart();
    const match = withoutLeadingComments.match(/^([a-z]+)/iu);
    return (match?.[1] || 'UNKNOWN').toUpperCase().slice(0, 32);
  }

  private readTargetStatus(result: unknown, method: string): number {
    if (typeof result === 'object' && result !== null && 'status' in result) {
      const status = (result as { status?: unknown }).status;
      if (typeof status === 'number' && Number.isInteger(status)) return status;
    }
    return method.toUpperCase() === 'POST'
      ? 201
      : method.toUpperCase() === 'DELETE'
        ? 204
        : 200;
  }

  private readRowsAffected(
    result: unknown,
    method: string,
  ): number | undefined {
    if (Array.isArray(result)) return result.length;
    if (typeof result === 'object' && result !== null) {
      const rows = (result as { rows?: unknown }).rows;
      if (Array.isArray(rows)) return rows.length;
      const rowCount = (result as { rowCount?: unknown }).rowCount;
      if (typeof rowCount === 'number' && rowCount >= 0) return rowCount;
    }
    return ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method.toUpperCase())
      ? 1
      : undefined;
  }

  readErrorStatus(error: unknown): number | undefined {
    if (error instanceof HttpException) return error.getStatus();
    if (typeof error === 'object' && error !== null && 'response' in error) {
      const response = (error as { response?: { status?: unknown } }).response;
      if (typeof response?.status === 'number') return response.status;
    }
    return undefined;
  }
}
