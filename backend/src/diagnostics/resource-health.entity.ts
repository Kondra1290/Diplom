import { Column, Entity, PrimaryColumn, UpdateDateColumn } from 'typeorm';

export type OperationalHealthStatus =
  | 'UNKNOWN'
  | 'HEALTHY'
  | 'DEGRADED'
  | 'UNREACHABLE'
  | 'TIMEOUT'
  | 'TLS_FAILED'
  | 'AUTH_FAILED'
  | 'CONFIGURATION_ERROR'
  | 'DISABLED';

@Entity({ name: 'resource_health_statuses' })
export class ResourceHealthStatus {
  @PrimaryColumn({ name: 'resource_code', type: 'varchar', length: 128 })
  resourceCode!: string;

  @Column({ type: 'varchar', length: 32 })
  status!: OperationalHealthStatus;

  @Column({ name: 'failure_code', type: 'varchar', length: 64, nullable: true })
  failureCode!: string | null;

  @Column({
    name: 'safe_message',
    type: 'varchar',
    length: 500,
    nullable: true,
  })
  safeMessage!: string | null;

  @Column({ name: 'latency_ms', type: 'integer', nullable: true })
  latencyMs!: number | null;

  @Column({ name: 'checked_at', type: 'timestamptz' })
  checkedAt!: Date;

  @Column({ name: 'last_success_at', type: 'timestamptz', nullable: true })
  lastSuccessAt!: Date | null;

  @Column({
    name: 'status_changed_at',
    type: 'timestamptz',
    nullable: true,
  })
  statusChangedAt!: Date | null;

  @Column({ name: 'consecutive_failures', type: 'integer', default: 0 })
  consecutiveFailures!: number;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
