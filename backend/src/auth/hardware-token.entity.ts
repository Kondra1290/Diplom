import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  PrimaryGeneratedColumn,
  UpdateDateColumn,
} from 'typeorm';

export type HardwareTokenStatus =
  'FIRST_USE_PENDING' | 'ACTIVE' | 'SUSPENDED' | 'REVOKED' | 'REPLACED';

export type HardwareTokenAssuranceLevel =
  'REMOVABLE_KEY_CONTAINER' | 'HARDWARE_CRYPTOGRAPHIC_KEY' | 'UNKNOWN';

@Entity({ name: 'hardware_tokens' })
@Index('idx_hardware_tokens_owner', ['ownerUsername', 'status'])
export class HardwareToken {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ name: 'owner_username', type: 'varchar', length: 64 })
  ownerUsername!: string;

  @Column({ type: 'varchar', length: 128 })
  manufacturer!: string;

  @Column({ type: 'varchar', length: 128 })
  model!: string;

  @Column({
    name: 'device_serial',
    type: 'varchar',
    length: 256,
    nullable: true,
  })
  deviceSerial!: string | null;

  @Column({ name: 'provider_name', type: 'varchar', length: 256 })
  providerName!: string;

  @Column({ name: 'container_id', type: 'varchar', length: 512 })
  containerId!: string;

  @Column({ name: 'public_key_fingerprint', type: 'varchar', length: 128 })
  publicKeyFingerprint!: string;

  @Column({
    name: 'certificate_serial',
    type: 'varchar',
    length: 256,
    unique: true,
  })
  certificateSerial!: string;

  @Column({
    name: 'certificate_fingerprint',
    type: 'varchar',
    length: 128,
    unique: true,
  })
  certificateFingerprint!: string;

  @Column({ name: 'certificate_not_after', type: 'timestamptz' })
  certificateNotAfter!: Date;

  @Column({ name: 'assurance_level', type: 'varchar', length: 32 })
  assuranceLevel!: HardwareTokenAssuranceLevel;

  @Column({ type: 'varchar', length: 32 })
  status!: HardwareTokenStatus;

  @Column({ name: 'first_used_at', type: 'timestamptz', nullable: true })
  firstUsedAt!: Date | null;

  @Column({ name: 'suspended_at', type: 'timestamptz', nullable: true })
  suspendedAt!: Date | null;

  @Column({ name: 'revoked_at', type: 'timestamptz', nullable: true })
  revokedAt!: Date | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
