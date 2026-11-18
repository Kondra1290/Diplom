import { randomUUID } from 'node:crypto';

import {
  BadRequestException,
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, LessThanOrEqual, MoreThan, Repository } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { LdapUserIdentity } from '../ldap/ldap.service';
import { Resource } from '../resources/resource.entity';
import { AccessRequest } from './access-request.entity';
import { AccessApproval, AccessApprovalStatus } from './access-approval.entity';

const APPROVAL_RESERVATION_TTL_MS = 2 * 60 * 1000;

export interface AccessApprovalReservation {
  approvalId: string;
  reservationId: string;
  expiresAt: Date;
}

export interface AccessApprovalSummary {
  id: string;
  correlationId: string;
  requesterUsername: string;
  resourceCode: string;
  justification: string;
  status: AccessApprovalStatus;
  requestedAt: string;
  expiresAt: string;
  decidedAt: string | null;
  decidedBy: string | null;
  decisionComment: string | null;
  reservedAt: string | null;
  reservationExpiresAt: string | null;
}

@Injectable()
export class AccessApprovalService {
  constructor(
    @InjectRepository(AccessApproval)
    private readonly repository: Repository<AccessApproval>,
    private readonly dataSource: DataSource,
    private readonly auditService: AuditService,
  ) {}

  async create(
    correlationId: string,
    identity: LdapUserIdentity,
    resource: Resource,
    justification: string,
    ipAddress?: string,
  ): Promise<AccessApprovalSummary> {
    const normalized = justification.trim();
    if (!normalized) {
      throw new ForbiddenException('Укажите обоснование доступа');
    }
    if (/[<>]/u.test(normalized)) {
      throw new BadRequestException(
        'Обоснование не должно содержать HTML-разметку',
      );
    }

    const entity = await this.repository.save({
      correlationId,
      requesterUsername: identity.username,
      resourceCode: resource.code,
      justification: normalized,
      status: 'PENDING',
      expiresAt: new Date(Date.now() + resource.approvalTtlSeconds * 1000),
      decidedAt: null,
      decidedBy: null,
      decisionComment: null,
      consumedAt: null,
      reservationId: null,
      reservedAt: null,
      reservationExpiresAt: null,
    });
    await this.auditService.record({
      correlationId,
      eventTypeCode: 'ACCESS_APPROVAL_REQUESTED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'approve_access',
      actorUsername: identity.username,
      actorRole: identity.role,
      actorGroups: identity.groups,
      objectName: resource.code,
      ipAddress,
    });
    return this.toSummary(entity);
  }

  async listMine(username: string): Promise<AccessApprovalSummary[]> {
    await this.expirePending();
    const rows = await this.repository.find({
      where: { requesterUsername: username.trim().toLowerCase() },
      order: { requestedAt: 'DESC' },
      take: 50,
    });
    return rows.map((row) => this.toSummary(row));
  }

  async listForAdministrator(
    status?: AccessApprovalStatus,
  ): Promise<AccessApprovalSummary[]> {
    await this.expirePending();
    const rows = await this.repository.find({
      where: status ? { status } : {},
      order: { requestedAt: 'DESC' },
      take: 200,
    });
    return rows.map((row) => this.toSummary(row));
  }

  async decide(
    id: string,
    decision: 'APPROVED' | 'REJECTED',
    administrator: LdapUserIdentity,
    comment?: string,
    ipAddress?: string,
  ): Promise<AccessApprovalSummary> {
    await this.expirePending();
    const row = await this.repository.findOneBy({ id });
    if (!row) throw new NotFoundException('Заявка на согласование не найдена');
    if (row.requesterUsername === administrator.username) {
      throw new ForbiddenException(
        'Пользователь не может согласовать собственную заявку',
      );
    }
    const expectedStatus = decision === 'APPROVED' ? 'PENDING' : row.status;
    const canDecide =
      row.status === 'PENDING' ||
      (decision === 'REJECTED' && row.status === 'APPROVED');
    if (!canDecide) {
      throw new ConflictException('Заявка уже обработана или истекла');
    }
    const updated = await this.dataSource.transaction(async (manager) => {
      const approvals = manager.getRepository(AccessApproval);
      const changed = await approvals.update(
        { id, status: expectedStatus },
        {
          status: decision,
          decidedAt: new Date(),
          decidedBy: administrator.username,
          decisionComment: comment?.trim() || null,
        },
      );
      if (changed.affected !== 1)
        throw new ConflictException('Состояние заявки изменилось');

      if (decision === 'REJECTED') {
        await manager
          .getRepository(AccessRequest)
          .update(
            { correlationId: row.correlationId, status: 'AWAITING_APPROVAL' },
            { status: 'DENIED', decidedAt: new Date() },
          );
      }

      await this.auditService.record(
        {
          correlationId: row.correlationId,
          eventTypeCode:
            decision === 'APPROVED'
              ? 'ACCESS_APPROVAL_APPROVED'
              : 'ACCESS_APPROVAL_REJECTED',
          resultCode: decision === 'APPROVED' ? 'ALLOW' : 'DENY',
          severityCode: decision === 'APPROVED' ? 'INFO' : 'WARN',
          actionCode: 'approve_access',
          actorUsername: administrator.username,
          actorRole: administrator.role,
          actorGroups: administrator.groups,
          objectName: row.resourceCode,
          ipAddress,
          message:
            decision === 'REJECTED' && row.status === 'APPROVED'
              ? 'Ранее выданное разрешение отозвано до создания доступа'
              : undefined,
        },
        manager,
      );
      return (await approvals.findOneBy({ id }))!;
    });
    return this.toSummary(updated);
  }

  async reserve(
    id: string,
    username: string,
    resourceCode: string,
  ): Promise<AccessApprovalReservation> {
    await this.refreshLifecycle(id);
    const row = await this.repository.findOneBy({ id });
    if (
      !row ||
      row.requesterUsername !== username ||
      row.resourceCode !== resourceCode
    ) {
      throw new ForbiddenException('Согласование не относится к этому запросу');
    }
    if (row.status === 'CONSUMED') {
      throw new ConflictException('Согласование уже использовано');
    }
    if (row.status === 'RESERVED') {
      throw new ConflictException(
        'Согласование уже используется для создания другой сессии',
      );
    }
    if (row.status !== 'APPROVED' || row.expiresAt.getTime() <= Date.now()) {
      throw new ForbiddenException(
        'Согласование не одобрено или срок действия истёк',
      );
    }
    const reservedAt = new Date();
    const reservationExpiresAt = new Date(
      Math.min(
        row.expiresAt.getTime(),
        reservedAt.getTime() + APPROVAL_RESERVATION_TTL_MS,
      ),
    );
    const reservationId = randomUUID();

    await this.dataSource.transaction(async (manager) => {
      const changed = await manager.getRepository(AccessApproval).update(
        { id, status: 'APPROVED' },
        {
          status: 'RESERVED',
          reservationId,
          reservedAt,
          reservationExpiresAt,
        },
      );
      if (changed.affected !== 1)
        throw new ConflictException(
          'Согласование уже используется для создания другой сессии',
        );
      await this.auditService.record(
        {
          correlationId: row.correlationId,
          eventTypeCode: 'ACCESS_APPROVAL_RESERVED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'approve_access',
          actorUsername: username,
          objectName: resourceCode,
          message: 'Согласование зарезервировано для создания сессии',
        },
        manager,
      );
    });

    return { approvalId: id, reservationId, expiresAt: reservationExpiresAt };
  }

  async commit(
    reservation: AccessApprovalReservation,
    username: string,
    resourceCode: string,
  ): Promise<void> {
    const row = await this.requireReservationOwner(
      reservation.approvalId,
      username,
      resourceCode,
    );
    const now = new Date();

    await this.dataSource.transaction(async (manager) => {
      const changed = await manager.getRepository(AccessApproval).update(
        {
          id: reservation.approvalId,
          status: 'RESERVED',
          reservationId: reservation.reservationId,
          reservationExpiresAt: MoreThan(now),
          expiresAt: MoreThan(now),
        },
        {
          status: 'CONSUMED',
          consumedAt: now,
          reservationId: null,
          reservedAt: null,
          reservationExpiresAt: null,
        },
      );
      if (changed.affected !== 1) {
        throw new ConflictException(
          'Резерв согласования истёк или был освобождён',
        );
      }
      await manager
        .getRepository(AccessRequest)
        .update(
          { correlationId: row.correlationId, status: 'AWAITING_APPROVAL' },
          { status: 'CLOSED', decidedAt: new Date() },
        );
      await this.auditService.record(
        {
          correlationId: row.correlationId,
          eventTypeCode: 'ACCESS_APPROVAL_CONSUMED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'approve_access',
          actorUsername: username,
          objectName: resourceCode,
        },
        manager,
      );
    });
  }

  async release(
    reservation: AccessApprovalReservation,
    username: string,
    resourceCode: string,
    reason = 'Создание сессии завершилось технической ошибкой',
  ): Promise<boolean> {
    const row = await this.requireReservationOwner(
      reservation.approvalId,
      username,
      resourceCode,
    );
    const now = new Date();
    const expired = row.expiresAt.getTime() <= now.getTime();

    return this.dataSource.transaction(async (manager) => {
      const changed = await manager.getRepository(AccessApproval).update(
        {
          id: reservation.approvalId,
          status: 'RESERVED',
          reservationId: reservation.reservationId,
        },
        {
          status: expired ? 'EXPIRED' : 'APPROVED',
          reservationId: null,
          reservedAt: null,
          reservationExpiresAt: null,
          decidedAt: expired ? (row.decidedAt ?? now) : row.decidedAt,
        },
      );
      if (changed.affected !== 1) return false;

      if (expired) {
        await manager
          .getRepository(AccessRequest)
          .update(
            { correlationId: row.correlationId, status: 'AWAITING_APPROVAL' },
            { status: 'CLOSED', decidedAt: now },
          );
      }

      await this.auditService.record(
        {
          correlationId: row.correlationId,
          eventTypeCode: expired
            ? 'ACCESS_APPROVAL_EXPIRED'
            : 'ACCESS_APPROVAL_RELEASED',
          resultCode: expired ? 'DENY' : 'SUCCESS',
          severityCode: 'WARN',
          actionCode: 'approve_access',
          actorUsername: username,
          objectName: resourceCode,
          message: expired
            ? 'Согласование истекло во время создания сессии'
            : reason,
        },
        manager,
      );
      return true;
    });
  }

  private async expirePending(): Promise<void> {
    await this.recoverStaleReservations();
    const now = new Date();
    const expired = await this.repository.find({
      where: [
        { status: 'PENDING', expiresAt: LessThanOrEqual(now) },
        { status: 'APPROVED', expiresAt: LessThanOrEqual(now) },
      ],
    });
    for (const row of expired) {
      await this.dataSource.transaction(async (manager) => {
        const changed = await manager
          .getRepository(AccessApproval)
          .update(
            { id: row.id, status: row.status },
            { status: 'EXPIRED', decidedAt: row.decidedAt ?? now },
          );
        if (changed.affected !== 1) return;
        await manager
          .getRepository(AccessRequest)
          .update(
            { correlationId: row.correlationId, status: 'AWAITING_APPROVAL' },
            { status: 'CLOSED', decidedAt: now },
          );
        await this.auditService.record(
          {
            correlationId: row.correlationId,
            eventTypeCode: 'ACCESS_APPROVAL_EXPIRED',
            resultCode: 'DENY',
            severityCode: 'WARN',
            actionCode: 'approve_access',
            actorUsername: row.requesterUsername,
            objectName: row.resourceCode,
          },
          manager,
        );
      });
    }
  }

  private async refreshLifecycle(id: string): Promise<void> {
    await this.recoverStaleReservations(id);
    const row = await this.repository.findOneBy({ id });
    if (
      !row ||
      !['PENDING', 'APPROVED'].includes(row.status) ||
      row.expiresAt.getTime() > Date.now()
    ) {
      return;
    }

    const now = new Date();
    await this.dataSource.transaction(async (manager) => {
      const changed = await manager
        .getRepository(AccessApproval)
        .update(
          { id, status: row.status },
          { status: 'EXPIRED', decidedAt: row.decidedAt ?? now },
        );
      if (changed.affected !== 1) return;
      await manager
        .getRepository(AccessRequest)
        .update(
          { correlationId: row.correlationId, status: 'AWAITING_APPROVAL' },
          { status: 'CLOSED', decidedAt: now },
        );
      await this.recordExpiration(row, manager);
    });
  }

  private async recoverStaleReservations(id?: string): Promise<void> {
    const now = new Date();
    const stale = await this.repository.find({
      where: {
        ...(id ? { id } : {}),
        status: 'RESERVED',
        reservationExpiresAt: LessThanOrEqual(now),
      },
    });

    for (const row of stale) {
      if (!row.reservationId) continue;
      const expired = row.expiresAt.getTime() <= now.getTime();
      await this.dataSource.transaction(async (manager) => {
        const changed = await manager.getRepository(AccessApproval).update(
          {
            id: row.id,
            status: 'RESERVED',
            reservationId: row.reservationId!,
          },
          {
            status: expired ? 'EXPIRED' : 'APPROVED',
            reservationId: null,
            reservedAt: null,
            reservationExpiresAt: null,
            decidedAt: expired ? (row.decidedAt ?? now) : row.decidedAt,
          },
        );
        if (changed.affected !== 1) return;

        if (expired) {
          await manager
            .getRepository(AccessRequest)
            .update(
              { correlationId: row.correlationId, status: 'AWAITING_APPROVAL' },
              { status: 'CLOSED', decidedAt: now },
            );
          await this.recordExpiration(row, manager);
          return;
        }

        await this.auditService.record(
          {
            correlationId: row.correlationId,
            eventTypeCode: 'ACCESS_APPROVAL_RELEASED',
            resultCode: 'SUCCESS',
            severityCode: 'WARN',
            actionCode: 'approve_access',
            actorUsername: row.requesterUsername,
            objectName: row.resourceCode,
            message:
              'Просроченный резерв согласования автоматически освобождён',
          },
          manager,
        );
      });
    }
  }

  private async requireReservationOwner(
    id: string,
    username: string,
    resourceCode: string,
  ): Promise<AccessApproval> {
    const row = await this.repository.findOneBy({ id });
    if (
      !row ||
      row.requesterUsername !== username ||
      row.resourceCode !== resourceCode
    ) {
      throw new ForbiddenException('Согласование не относится к этому запросу');
    }
    return row;
  }

  private async recordExpiration(
    row: AccessApproval,
    manager: Parameters<AuditService['record']>[1],
  ): Promise<void> {
    await this.auditService.record(
      {
        correlationId: row.correlationId,
        eventTypeCode: 'ACCESS_APPROVAL_EXPIRED',
        resultCode: 'DENY',
        severityCode: 'WARN',
        actionCode: 'approve_access',
        actorUsername: row.requesterUsername,
        objectName: row.resourceCode,
      },
      manager,
    );
  }

  private toSummary(row: AccessApproval): AccessApprovalSummary {
    return {
      id: row.id,
      correlationId: row.correlationId,
      requesterUsername: row.requesterUsername,
      resourceCode: row.resourceCode,
      justification: row.justification,
      status: row.status,
      requestedAt: row.requestedAt.toISOString(),
      expiresAt: row.expiresAt.toISOString(),
      decidedAt: row.decidedAt?.toISOString() ?? null,
      decidedBy: row.decidedBy,
      decisionComment: row.decisionComment,
      reservedAt: row.reservedAt?.toISOString() ?? null,
      reservationExpiresAt: row.reservationExpiresAt?.toISOString() ?? null,
    };
  }
}
