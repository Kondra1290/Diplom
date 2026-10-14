import {
  Column,
  CreateDateColumn,
  Entity,
  PrimaryColumn,
  UpdateDateColumn,
} from 'typeorm';

export type ManagedAccountType =
  'INTERACTIVE_ADMIN' | 'SERVICE_SIMPLE' | 'SERVICE_DEPENDENT' | 'EMERGENCY';

export type ManagedAccountDependencyMode = 'NONE' | 'REGISTERED' | 'UNKNOWN';
export type CredentialVerificationStatus =
  'UNKNOWN' | 'OK' | 'FAILED' | 'OUT_OF_SYNC';

@Entity({ name: 'credential_references' })
export class CredentialReference {
  @PrimaryColumn({ type: 'uuid' })
  id!: string;

  @Column({ type: 'varchar', length: 255, unique: true })
  label!: string;

  @Column({ name: 'vault_mount', type: 'varchar', length: 128 })
  vaultMount!: string;

  @Column({ name: 'vault_path', type: 'varchar', length: 512 })
  vaultPath!: string;

  @Column({
    name: 'owner_username',
    type: 'varchar',
    length: 64,
    nullable: true,
  })
  ownerUsername!: string | null;

  @Column({
    name: 'connector_type',
    type: 'varchar',
    length: 64,
    nullable: true,
  })
  connectorType!: string | null;

  @Column({ name: 'target_url', type: 'text', nullable: true })
  targetUrl!: string | null;

  @Column({ type: 'boolean', default: true })
  active!: boolean;

  @Column({ name: 'account_type', type: 'varchar', length: 32 })
  accountType!: ManagedAccountType;

  @Column({ name: 'dependency_mode', type: 'varchar', length: 32 })
  dependencyMode!: ManagedAccountDependencyMode;

  @Column({ name: 'rotation_enabled', type: 'boolean', default: false })
  rotationEnabled!: boolean;

  @Column({ name: 'rotation_interval_seconds', type: 'integer' })
  rotationIntervalSeconds!: number;

  @Column({ name: 'last_rotation_at', type: 'timestamptz', nullable: true })
  lastRotationAt!: Date | null;

  @Column({ name: 'next_rotation_at', type: 'timestamptz', nullable: true })
  nextRotationAt!: Date | null;

  @Column({ name: 'last_verified_at', type: 'timestamptz', nullable: true })
  lastVerifiedAt!: Date | null;

  @Column({ name: 'verification_status', type: 'varchar', length: 32 })
  verificationStatus!: CredentialVerificationStatus;

  @Column({
    name: 'verification_error',
    type: 'varchar',
    length: 500,
    nullable: true,
  })
  verificationError!: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
