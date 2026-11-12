import {
  Column,
  CreateDateColumn,
  Entity,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
} from 'typeorm';

import { TrustedDevice } from './trusted-device.entity';

export type SoftwareCertificateEnrollmentStatus =
  | 'PENDING_APPROVAL'
  | 'APPROVED'
  | 'REJECTED'
  | 'CANCELLED'
  | 'READY'
  | 'CLAIMED'
  | 'CERTIFICATE_ISSUED'
  | 'COMPLETED'
  | 'FAILED'
  | 'EXPIRED';

export type SoftwareCertificateKeyPlatform = 'WINDOWS' | 'LINUX';
export type SoftwareCertificateKeyProtection = 'WINDOWS_TPM' | 'LINUX_TPM2';

@Entity({ name: 'software_certificate_enrollments' })
export class SoftwareCertificateEnrollment {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ type: 'varchar', length: 64 })
  username!: string;

  @ManyToOne(() => TrustedDevice, { nullable: false, eager: true })
  @JoinColumn({ name: 'trusted_device_id' })
  trustedDevice!: TrustedDevice;

  @Column({ type: 'varchar', length: 32 })
  status!: SoftwareCertificateEnrollmentStatus;

  @Column({ name: 'requested_by', type: 'varchar', length: 128 })
  requestedBy!: string;

  @Column({ name: 'decided_by', type: 'varchar', length: 128, nullable: true })
  decidedBy!: string | null;

  @Column({ name: 'decided_at', type: 'timestamptz', nullable: true })
  decidedAt!: Date | null;

  @Column({
    name: 'decision_comment',
    type: 'varchar',
    length: 1000,
    nullable: true,
  })
  decisionComment!: string | null;

  @CreateDateColumn({ name: 'requested_at', type: 'timestamptz' })
  requestedAt!: Date;

  @Column({ name: 'expires_at', type: 'timestamptz' })
  expiresAt!: Date;

  @Column({ name: 'validity_days', type: 'integer' })
  validityDays!: number;

  @Column({
    name: 'enrollment_secret_hash',
    type: 'varchar',
    length: 128,
    select: false,
  })
  enrollmentSecretHash!: string;

  @Column({
    name: 'enrollment_secret_consumed_at',
    type: 'timestamptz',
    nullable: true,
  })
  enrollmentSecretConsumedAt!: Date | null;

  @Column({
    name: 'run_secret_hash',
    type: 'varchar',
    length: 128,
    nullable: true,
    select: false,
  })
  runSecretHash!: string | null;

  @Column({ name: 'claimed_at', type: 'timestamptz', nullable: true })
  claimedAt!: Date | null;

  @Column({ name: 'claimed_ip', type: 'varchar', length: 64, nullable: true })
  claimedIp!: string | null;

  @Column({
    name: 'device_challenge_hash',
    type: 'varchar',
    length: 128,
    select: false,
  })
  deviceChallengeHash!: string;

  @Column({ name: 'csr_pem', type: 'text', nullable: true, select: false })
  csrPem!: string | null;

  @Column({
    name: 'certificate_pem',
    type: 'text',
    nullable: true,
    select: false,
  })
  certificatePem!: string | null;

  @Column({
    name: 'certificate_chain_pem',
    type: 'text',
    nullable: true,
    select: false,
  })
  certificateChainPem!: string | null;

  @Column({
    name: 'certificate_serial',
    type: 'varchar',
    length: 256,
    nullable: true,
  })
  certificateSerial!: string | null;

  @Column({
    name: 'certificate_fingerprint',
    type: 'varchar',
    length: 128,
    nullable: true,
  })
  certificateFingerprint!: string | null;

  @Column({
    name: 'certificate_not_after',
    type: 'timestamptz',
    nullable: true,
  })
  certificateNotAfter!: Date | null;

  @Column({ name: 'key_platform', type: 'varchar', length: 16, nullable: true })
  keyPlatform!: SoftwareCertificateKeyPlatform | null;

  @Column({
    name: 'key_provider',
    type: 'varchar',
    length: 128,
    nullable: true,
  })
  keyProvider!: string | null;

  @Column({
    name: 'key_protection',
    type: 'varchar',
    length: 32,
    nullable: true,
  })
  keyProtection!: SoftwareCertificateKeyProtection | null;

  @Column({
    name: 'key_attestation_level',
    type: 'varchar',
    length: 32,
    nullable: true,
  })
  keyAttestationLevel!: 'TPM_DECLARED' | 'TPM_ATTESTED' | null;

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

  @Column({ name: 'completed_at', type: 'timestamptz', nullable: true })
  completedAt!: Date | null;

  @Column({
    name: 'failure_message',
    type: 'varchar',
    length: 500,
    nullable: true,
  })
  failureMessage!: string | null;
}
