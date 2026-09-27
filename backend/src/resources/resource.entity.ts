import {
  Column,
  CreateDateColumn,
  Entity,
  PrimaryGeneratedColumn,
  UpdateDateColumn,
} from 'typeorm';

@Entity({ name: 'resources' })
export class Resource {
  @PrimaryGeneratedColumn()
  id!: number;

  @Column({ type: 'varchar', length: 128, unique: true })
  code!: string;

  @Column({ type: 'varchar', length: 255 })
  name!: string;

  @Column({ type: 'text', nullable: true })
  description!: string | null;

  // Transient values populated from the protected credential reference.
  vaultMount!: string;

  vaultPath!: string;

  @Column({ name: 'credential_reference_id', type: 'uuid' })
  credentialReferenceId!: string;

  @Column({
    name: 'allowed_action',
    type: 'varchar',
    length: 64,
    default: 'open_session',
  })
  allowedAction!: string;

  @Column({
    name: 'connector_type',
    type: 'varchar',
    length: 64,
    default: 'http_basic',
  })
  connectorType!: string;

  @Column({
    name: 'connector_profile_code',
    type: 'varchar',
    length: 64,
    nullable: false,
  })
  connectorProfileCode!: string;

  @Column({
    name: 'connector_config',
    type: 'jsonb',
    default: () => "'{}'::jsonb",
  })
  connectorConfig!: Record<string, string | string[]>;

  @Column({ name: 'target_url', type: 'text', nullable: true })
  targetUrl!: string | null;

  @Column({
    name: 'session_ttl_seconds',
    type: 'integer',
    default: 300,
  })
  sessionTtlSeconds!: number;

  @Column({ name: 'approval_required', type: 'boolean', default: false })
  approvalRequired!: boolean;

  @Column({ name: 'critical_resource', type: 'boolean', default: false })
  criticalResource!: boolean;

  @Column({
    name: 'approval_policy_locked',
    type: 'boolean',
    default: false,
  })
  approvalPolicyLocked!: boolean;

  @Column({ name: 'approval_ttl_seconds', type: 'integer', default: 900 })
  approvalTtlSeconds!: number;

  @Column({ name: 'dynamic_accounts', type: 'boolean', default: false })
  dynamicAccounts!: boolean;

  @Column({ type: 'boolean', default: true })
  active!: boolean;

  @Column({
    name: 'access_allowed_cidrs',
    type: 'jsonb',
    default: () => `'["0.0.0.0/0", "::/0"]'::jsonb`,
  })
  accessAllowedCidrs!: string[];

  @Column({
    name: 'access_timezone',
    type: 'varchar',
    length: 128,
    default: 'Europe/Moscow',
  })
  accessTimezone!: string;

  @Column({ name: 'access_start_hour', type: 'integer', default: 0 })
  accessStartHour!: number;

  @Column({ name: 'access_end_hour', type: 'integer', default: 24 })
  accessEndHour!: number;

  @Column({
    name: 'access_allowed_weekdays',
    type: 'jsonb',
    default: () =>
      `'["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]'::jsonb`,
  })
  accessAllowedWeekdays!: string[];

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
