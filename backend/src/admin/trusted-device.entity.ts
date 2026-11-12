import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  PrimaryColumn,
  UpdateDateColumn,
} from 'typeorm';

export type TrustedDevicePlatform = 'WINDOWS' | 'LINUX' | 'MACOS' | 'OTHER';
export type TrustedDeviceAssurance =
  'SOFTWARE' | 'TPM_DECLARED' | 'TPM_ATTESTED';
export type TrustedDeviceStatus =
  'PENDING_PROOF' | 'ACTIVE' | 'SUSPENDED' | 'REVOKED' | 'DELETED';

@Entity({ name: 'trusted_devices' })
@Index('idx_trusted_devices_status', ['status', 'registeredAt'])
export class TrustedDevice {
  @PrimaryColumn('uuid')
  id!: string;

  @Column({ type: 'varchar', length: 128 })
  name!: string;

  @Column({ type: 'varchar', length: 32 })
  platform!: TrustedDevicePlatform;

  @Column({ name: 'assurance_level', type: 'varchar', length: 32 })
  assuranceLevel!: TrustedDeviceAssurance;

  @Column({ type: 'varchar', length: 32 })
  status!: TrustedDeviceStatus;

  @Column({ name: 'public_key_fingerprint', type: 'varchar', length: 128 })
  publicKeyFingerprint!: string;

  @Column({ name: 'certificate_serial', type: 'varchar', length: 256 })
  certificateSerial!: string;

  @Column({ name: 'certificate_fingerprint', type: 'varchar', length: 128 })
  certificateFingerprint!: string;

  @Column({ name: 'certificate_not_after', type: 'timestamptz' })
  certificateNotAfter!: Date;

  @Column({ name: 'certificate_pem', type: 'text', select: false })
  certificatePem!: string;

  @Column({ name: 'certificate_chain_pem', type: 'text', select: false })
  certificateChainPem!: string;

  @Column({
    name: 'proof_challenge_hash',
    type: 'varchar',
    length: 128,
    nullable: true,
    select: false,
  })
  proofChallengeHash!: string | null;

  @Column({ name: 'proof_expires_at', type: 'timestamptz', nullable: true })
  proofExpiresAt!: Date | null;

  @Column({ name: 'registered_by', type: 'varchar', length: 128 })
  registeredBy!: string;

  @CreateDateColumn({ name: 'registered_at', type: 'timestamptz' })
  registeredAt!: Date;

  @Column({ name: 'activated_at', type: 'timestamptz', nullable: true })
  activatedAt!: Date | null;

  @Column({ name: 'last_seen_at', type: 'timestamptz', nullable: true })
  lastSeenAt!: Date | null;

  @Column({ name: 'suspended_at', type: 'timestamptz', nullable: true })
  suspendedAt!: Date | null;

  @Column({ name: 'revoked_at', type: 'timestamptz', nullable: true })
  revokedAt!: Date | null;

  @Column({ name: 'deleted_at', type: 'timestamptz', nullable: true })
  deletedAt!: Date | null;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
