import { randomUUID } from 'node:crypto';

import {
  ConflictException,
  Injectable,
  Logger,
  NotFoundException,
  OnModuleDestroy,
  OnModuleInit,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { DataSource } from 'typeorm';
import { LessThanOrEqual } from 'typeorm';

import { AccessSessionService } from '../access/access-session.service';
import { AuditService } from '../audit/audit.service';
import { LdapUserIdentity } from '../ldap/ldap.service';
import { UserResourceAccessPolicy } from '../resources/user-resource-access-policy.entity';
import {
  AccessReviewCampaign,
  AccessReviewDecision,
  AccessReviewItem,
} from './access-review.entity';

interface ReviewContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

@Injectable()
export class AccessReviewService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(AccessReviewService.name);
  private readonly automaticEnabled: boolean;
  private readonly intervalSeconds: number;
  private timer?: NodeJS.Timeout;

  constructor(
    private readonly dataSource: DataSource,
    private readonly auditService: AuditService,
    private readonly accessSessionService: AccessSessionService,
    configService: ConfigService,
  ) {
    this.automaticEnabled =
      configService.get<string>('ACCESS_REVIEW_AUTOMATIC_ENABLED', 'true') !==
      'false';
    const configuredInterval = Number(
      configService.get<string>('ACCESS_REVIEW_INTERVAL_SECONDS', '21600'),
    );
    this.intervalSeconds = Number.isFinite(configuredInterval)
      ? Math.max(300, Math.floor(configuredInterval))
      : 21_600;
  }

  onModuleInit(): void {
    if (!this.automaticEnabled) return;
    setImmediate(() => void this.runScheduledReview().catch(() => undefined));
    this.timer = setInterval(
      () => void this.runScheduledReview().catch(() => undefined),
      this.intervalSeconds * 1000,
    );
    this.timer.unref();
  }

  onModuleDestroy(): void {
    if (this.timer) clearInterval(this.timer);
  }

  private async runScheduledReview(): Promise<void> {
    const campaigns = this.dataSource.getRepository(AccessReviewCampaign);
    if (await campaigns.findOneBy({ status: 'OPEN' })) return;
    const dueAssignments = await this.dataSource
      .getRepository(UserResourceAccessPolicy)
      .count({ where: { reviewDueAt: LessThanOrEqual(new Date()) } });
    if (dueAssignments === 0) return;

    try {
      await this.start({
        actor: {
          username: 'system-access-review',
          displayName: 'Automatic access review',
          role: 'user',
          groups: [],
          canManageSystem: true,
          canApproveAccess: false,
        },
      });
    } catch (error: unknown) {
      this.logger.warn(
        `Automatic access review could not start: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
  }

  async list(): Promise<AccessReviewCampaign[]> {
    return this.dataSource.getRepository(AccessReviewCampaign).find({
      order: { createdAt: 'DESC' },
      take: 20,
    });
  }

  async start(context: ReviewContext): Promise<AccessReviewCampaign> {
    return this.dataSource.transaction(async (manager) => {
      const campaigns = manager.getRepository(AccessReviewCampaign);
      const existing = await campaigns.findOneBy({ status: 'OPEN' });
      if (existing) {
        throw new ConflictException(
          'Незавершённая ревизия прав уже существует',
        );
      }

      const policies = await manager
        .getRepository(UserResourceAccessPolicy)
        .find({
          order: { username: 'ASC', resourceCode: 'ASC' },
        });
      if (policies.length === 0) {
        throw new ConflictException('Нет назначений доступа для ревизии');
      }

      const campaign = await campaigns.save(
        campaigns.create({
          status: 'OPEN',
          createdBy: context.actor.username,
          dueAt: new Date(Date.now() + 14 * 24 * 60 * 60 * 1000),
          completedAt: null,
        }),
      );
      const items = manager.getRepository(AccessReviewItem);
      campaign.items = await items.save(
        policies.map((policy) =>
          items.create({
            campaignId: campaign.id,
            policyId: policy.id,
            username: policy.username,
            resourceCode: policy.resourceCode,
            decision: 'PENDING',
            reviewedAt: null,
            reviewedBy: null,
            comment: null,
          }),
        ),
      );

      await this.auditService.record(
        {
          correlationId: randomUUID(),
          eventTypeCode: 'ACCESS_REVIEW_STARTED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'review_access',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          ipAddress: context.ipAddress,
          objectName: campaign.id,
          message: `Начата ревизия ${campaign.items.length} назначений доступа`,
        },
        manager,
      );

      return campaign;
    });
  }

  async decide(
    itemId: string,
    decision: Exclude<AccessReviewDecision, 'PENDING'>,
    comment: string | undefined,
    context: ReviewContext,
  ): Promise<AccessReviewCampaign> {
    const outcome = await this.dataSource.transaction(async (manager) => {
      const items = manager.getRepository(AccessReviewItem);
      const item = await items.findOneBy({ id: itemId });
      if (!item) throw new NotFoundException('Назначение ревизии не найдено');
      const campaigns = manager.getRepository(AccessReviewCampaign);
      const campaign = await campaigns.findOneBy({ id: item.campaignId });
      if (!campaign || campaign.status !== 'OPEN') {
        throw new ConflictException('Ревизия уже завершена');
      }

      item.decision = decision;
      item.reviewedAt = new Date();
      item.reviewedBy = context.actor.username;
      item.comment = comment?.trim() || null;
      await items.save(item);

      if (decision === 'CONFIRMED' && item.policyId) {
        await manager.getRepository(UserResourceAccessPolicy).update(
          { id: item.policyId },
          {
            lastReviewedAt: item.reviewedAt,
            lastReviewedBy: context.actor.username,
            reviewDueAt: new Date(Date.now() + 90 * 24 * 60 * 60 * 1000),
          },
        );
      } else if (decision === 'REVOKE_REQUIRED' && item.policyId) {
        await manager
          .getRepository(UserResourceAccessPolicy)
          .delete({ id: item.policyId });
      }

      const pending = await items.countBy({
        campaignId: campaign.id,
        decision: 'PENDING',
      });
      if (pending === 0) {
        campaign.status = 'COMPLETED';
        campaign.completedAt = new Date();
        await campaigns.save(campaign);
      }

      await this.auditService.record(
        {
          correlationId: randomUUID(),
          eventTypeCode: 'ACCESS_REVIEW_DECIDED',
          resultCode: decision === 'CONFIRMED' ? 'SUCCESS' : 'DENY',
          severityCode: decision === 'CONFIRMED' ? 'INFO' : 'WARN',
          actionCode: 'review_access',
          actorUsername: context.actor.username,
          actorRole: context.actor.role,
          actorGroups: context.actor.groups,
          ipAddress: context.ipAddress,
          objectName: `${item.username}:${item.resourceCode}`,
          message:
            decision === 'CONFIRMED'
              ? 'Назначение доступа подтверждено'
              : 'Назначение доступа отозвано',
        },
        manager,
      );

      const refreshed = await campaigns.findOneByOrFail({ id: campaign.id });
      refreshed.items = await items.find({
        where: { campaignId: campaign.id },
        order: { username: 'ASC', resourceCode: 'ASC' },
      });
      return {
        campaign: refreshed,
        revoked:
          decision === 'REVOKE_REQUIRED'
            ? { username: item.username, resourceCode: item.resourceCode }
            : null,
      };
    });

    if (outcome.revoked) {
      await this.accessSessionService.closeUserResourceSessions(
        outcome.revoked.username,
        outcome.revoked.resourceCode,
      );
    }
    return outcome.campaign;
  }
}
