import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryColumn,
} from 'typeorm';

import { Resource } from '../resources/resource.entity';

export type AccessRequestStatus =
  | 'PENDING'
  | 'AWAITING_APPROVAL'
  | 'ALLOWED'
  | 'DENIED'
  | 'ACTIVE'
  | 'CLOSED'
  | 'ERROR';

@Entity({ name: 'access_requests' })
@Index('idx_access_requests_requested_at', ['requestedAt'])
@Index('idx_access_requests_actor_username', ['actorUsername'])
export class AccessRequest {
  @PrimaryColumn({ name: 'correlation_id', type: 'uuid' })
  correlationId!: string;

  @ManyToOne(() => Resource, { eager: true, nullable: false })
  @JoinColumn({ name: 'resource_id' })
  resource!: Resource;

  @CreateDateColumn({ name: 'requested_at', type: 'timestamptz' })
  requestedAt!: Date;

  @Column({ name: 'decided_at', type: 'timestamptz', nullable: true })
  decidedAt!: Date | null;

  @Column({ name: 'actor_username', type: 'varchar', length: 128 })
  actorUsername!: string;

  @Column({
    name: 'actor_role',
    type: 'varchar',
    length: 64,
    nullable: true,
  })
  actorRole!: string | null;

  @Column({ name: 'actor_groups', type: 'text', nullable: true })
  actorGroups!: string | null;

  @Column({ type: 'varchar', length: 64 })
  action!: string;

  @Column({ type: 'varchar', length: 32 })
  status!: AccessRequestStatus;

  @Column({
    name: 'ip_address',
    type: 'varchar',
    length: 64,
    nullable: true,
  })
  ipAddress!: string | null;

  @Column({
    name: 'certificate_serial',
    type: 'varchar',
    length: 128,
    nullable: true,
  })
  certificateSerial!: string | null;

  @Column({ name: 'session_id', type: 'uuid', nullable: true })
  sessionId!: string | null;

  @Column({ name: 'managed_account_id', type: 'uuid', nullable: true })
  managedAccountId!: string | null;

  @Column({
    name: 'connector_type',
    type: 'varchar',
    length: 64,
    nullable: true,
  })
  connectorType!: string | null;

  @Column({ name: 'session_opened_at', type: 'timestamptz', nullable: true })
  sessionOpenedAt!: Date | null;

  @Column({ name: 'session_closed_at', type: 'timestamptz', nullable: true })
  sessionClosedAt!: Date | null;

  @Column({
    name: 'termination_reason',
    type: 'varchar',
    length: 32,
    nullable: true,
  })
  terminationReason!: string | null;

  @Column({ name: 'activity_count', type: 'integer', default: 0 })
  activityCount!: number;

  @Column({ name: 'error_count', type: 'integer', default: 0 })
  errorCount!: number;

  @Column({ name: 'last_activity_at', type: 'timestamptz', nullable: true })
  lastActivityAt!: Date | null;
}
