import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
} from 'typeorm';

import { AuditLog } from './audit-log.entity';

@Entity({ name: 'security_alerts' })
@Index(['status', 'createdAt'])
export class SecurityAlert {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ name: 'correlation_id', type: 'uuid' })
  correlationId!: string;

  @Column({ name: 'audit_log_id', type: 'bigint', nullable: true })
  auditLogId!: string | null;

  @ManyToOne(() => AuditLog, { nullable: true })
  @JoinColumn({ name: 'audit_log_id' })
  auditLog!: AuditLog | null;

  @Column({ name: 'event_type', type: 'varchar', length: 128 })
  eventType!: string;

  @Column({ type: 'varchar', length: 16 })
  severity!: string;

  @Column({ name: 'actor_username', type: 'varchar', length: 128 })
  actorUsername!: string;

  @Column({ name: 'object_name', type: 'varchar', length: 255, nullable: true })
  objectName!: string | null;

  @Column({ type: 'text', nullable: true })
  message!: string | null;

  @Column({ type: 'varchar', length: 24, default: 'OPEN' })
  status!: 'OPEN' | 'ACKNOWLEDGED' | 'RESOLVED';

  @Column({
    name: 'deduplication_key',
    type: 'varchar',
    length: 255,
    nullable: true,
  })
  deduplicationKey!: string | null;

  @Column({ name: 'occurrence_count', type: 'integer', default: 1 })
  occurrenceCount!: number;

  @Column({ name: 'last_occurred_at', type: 'timestamptz' })
  lastOccurredAt!: Date;

  @Column({ name: 'resolved_at', type: 'timestamptz', nullable: true })
  resolvedAt!: Date | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @Column({ name: 'acknowledged_at', type: 'timestamptz', nullable: true })
  acknowledgedAt!: Date | null;

  @Column({
    name: 'acknowledged_by',
    type: 'varchar',
    length: 128,
    nullable: true,
  })
  acknowledgedBy!: string | null;
}

@Entity({ name: 'notification_outbox' })
@Index(['status', 'nextAttemptAt'])
export class NotificationOutbox {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ name: 'alert_id', type: 'uuid' })
  alertId!: string;

  @ManyToOne(() => SecurityAlert, { eager: true, onDelete: 'CASCADE' })
  @JoinColumn({ name: 'alert_id' })
  alert!: SecurityAlert;

  @Column({ type: 'varchar', length: 32 })
  destination!: string;

  @Column({ type: 'varchar', length: 24, default: 'PENDING' })
  status!: 'PENDING' | 'DELIVERED' | 'FAILED';

  @Column({ name: 'attempt_count', type: 'integer', default: 0 })
  attemptCount!: number;

  @Column({ name: 'next_attempt_at', type: 'timestamptz' })
  nextAttemptAt!: Date;

  @Column({ name: 'delivered_at', type: 'timestamptz', nullable: true })
  deliveredAt!: Date | null;

  @Column({ name: 'last_error', type: 'varchar', length: 500, nullable: true })
  lastError!: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;
}
