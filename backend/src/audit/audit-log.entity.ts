import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
} from 'typeorm';

import {
  AuditAction,
  AuditEventType,
  AuditObjectType,
  AuditResult,
  AuditSeverityLevel,
  AuditSource,
} from './audit-reference.entities';

@Entity({ name: 'audit_logs' })
@Index('idx_audit_logs_correlation_id', ['correlationId'])
@Index('idx_audit_logs_created_at', ['createdAt'])
@Index('idx_audit_logs_session_id', ['sessionId'])
export class AuditLog {
  @PrimaryGeneratedColumn({ type: 'bigint' })
  id!: string;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @Column({ name: 'correlation_id', type: 'uuid' })
  correlationId!: string;

  @Column({ name: 'session_id', type: 'uuid', nullable: true })
  sessionId!: string | null;

  @ManyToOne(() => AuditEventType, { eager: true, nullable: false })
  @JoinColumn({ name: 'event_type_id' })
  eventType!: AuditEventType;

  @ManyToOne(() => AuditSource, { eager: true, nullable: false })
  @JoinColumn({ name: 'source_id' })
  source!: AuditSource;

  @ManyToOne(() => AuditResult, { eager: true, nullable: false })
  @JoinColumn({ name: 'result_id' })
  result!: AuditResult;

  @ManyToOne(() => AuditSeverityLevel, { eager: true, nullable: false })
  @JoinColumn({ name: 'severity_id' })
  severity!: AuditSeverityLevel;

  @ManyToOne(() => AuditAction, { eager: true, nullable: false })
  @JoinColumn({ name: 'action_id' })
  action!: AuditAction;

  @ManyToOne(() => AuditObjectType, { eager: true, nullable: false })
  @JoinColumn({ name: 'object_type_id' })
  objectType!: AuditObjectType;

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

  @Column({
    name: 'object_name',
    type: 'varchar',
    length: 255,
    nullable: true,
  })
  objectName!: string | null;

  @Column({
    name: 'ip_address',
    type: 'varchar',
    length: 64,
    nullable: true,
  })
  ipAddress!: string | null;

  @Column({ type: 'text', nullable: true })
  message!: string | null;

  @Column({
    name: 'target_operation',
    type: 'varchar',
    length: 255,
    nullable: true,
  })
  targetOperation!: string | null;

  @Column({ name: 'target_status', type: 'integer', nullable: true })
  targetStatus!: number | null;

  @Column({ name: 'duration_ms', type: 'integer', nullable: true })
  durationMs!: number | null;

  @Column({ name: 'rows_affected', type: 'integer', nullable: true })
  rowsAffected!: number | null;

  @Column({
    name: 'previous_hash',
    type: 'bytea',
    nullable: true,
    select: false,
  })
  previousHash!: Buffer | null;

  @Column({ name: 'entry_hash', type: 'bytea', select: false })
  entryHash!: Buffer;

  @Column({ name: 'hash_schema_version', type: 'smallint', select: false })
  hashSchemaVersion!: number;
}
