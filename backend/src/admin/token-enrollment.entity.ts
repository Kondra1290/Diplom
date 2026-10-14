import {
  Column,
  CreateDateColumn,
  Entity,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
} from 'typeorm';

import {
  HardwareToken,
  HardwareTokenAssuranceLevel,
  HardwareTokenStatus,
} from '../auth/hardware-token.entity';

export interface HardwareTokenBindingSnapshot {
  ownerUsername: string;
  manufacturer: string;
  model: string;
  deviceSerial: string | null;
  providerName: string;
  containerId: string;
  publicKeyFingerprint: string;
  certificateSerial: string;
  certificateFingerprint: string;
  certificateNotAfter: string;
  certificatePem: string;
  certificateChainPem: string;
  assuranceLevel: HardwareTokenAssuranceLevel;
  status: HardwareTokenStatus;
  firstUsedAt: string | null;
  suspendedAt: string | null;
  lastSuspendedAt: string | null;
  lastRestoredAt: string | null;
  revokedAt: string | null;
}

export type TokenEnrollmentOperation = 'NEW' | 'REENROLL' | 'REPLACE';
export type TokenEnrollmentStatus =
  | 'PENDING_APPROVAL'
  | 'APPROVED'
  | 'REJECTED'
  | 'READY_FOR_ENROLLMENT'
  | 'CSR_RECEIVED'
  | 'CERTIFICATE_ISSUED'
  | 'FIRST_USE_PENDING'
  | 'ACTIVE'
  | 'CANCELLED'
  | 'EXPIRED'
  | 'FAILED';

@Entity({ name: 'token_enrollment_requests' })
export class TokenEnrollmentRequest {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ type: 'varchar', length: 64 })
  username!: string;

  @Column({ type: 'varchar', length: 32 })
  operation!: TokenEnrollmentOperation;

  @Column({ type: 'varchar', length: 40 })
  status!: TokenEnrollmentStatus;

  @Column({ name: 'requested_by', type: 'varchar', length: 128 })
  requestedBy!: string;

  @CreateDateColumn({ name: 'requested_at', type: 'timestamptz' })
  requestedAt!: Date;

  @Column({ name: 'expires_at', type: 'timestamptz' })
  expiresAt!: Date;

  @Column({ name: 'requested_validity_days', type: 'integer' })
  requestedValidityDays!: number;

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

  @Column({
    name: 'enrollment_secret_hash',
    type: 'varchar',
    length: 128,
    nullable: true,
    select: false,
  })
  enrollmentSecretHash!: string | null;

  @Column({
    name: 'enrollment_secret_expires_at',
    type: 'timestamptz',
    nullable: true,
  })
  enrollmentSecretExpiresAt!: Date | null;

  @Column({
    name: 'enrollment_secret_attempts',
    type: 'integer',
    default: 0,
  })
  enrollmentSecretAttempts!: number;

  @Column({
    name: 'enrollment_secret_consumed_at',
    type: 'timestamptz',
    nullable: true,
  })
  enrollmentSecretConsumedAt!: Date | null;

  @Column({
    name: 'enrollment_run_secret_hash',
    type: 'varchar',
    length: 128,
    nullable: true,
    select: false,
  })
  enrollmentRunSecretHash!: string | null;

  @Column({
    name: 'enrollment_run_expires_at',
    type: 'timestamptz',
    nullable: true,
  })
  enrollmentRunExpiresAt!: Date | null;

  @Column({
    name: 'enrollment_run_claimed_at',
    type: 'timestamptz',
    nullable: true,
  })
  enrollmentRunClaimedAt!: Date | null;

  @Column({ type: 'varchar', length: 128, nullable: true })
  manufacturer!: string | null;

  @Column({ type: 'varchar', length: 128, nullable: true })
  model!: string | null;

  @Column({
    name: 'device_serial',
    type: 'varchar',
    length: 256,
    nullable: true,
  })
  deviceSerial!: string | null;

  @Column({
    name: 'provider_name',
    type: 'varchar',
    length: 256,
    nullable: true,
  })
  providerName!: string | null;

  @Column({
    name: 'container_id',
    type: 'varchar',
    length: 512,
    nullable: true,
  })
  containerId!: string | null;

  @Column({
    name: 'assurance_level',
    type: 'varchar',
    length: 32,
    nullable: true,
  })
  assuranceLevel!: HardwareTokenAssuranceLevel | null;

  @Column({ name: 'csr_pem', type: 'text', nullable: true, select: false })
  csrPem!: string | null;

  @Column({
    name: 'public_key_fingerprint',
    type: 'varchar',
    length: 128,
    nullable: true,
  })
  publicKeyFingerprint!: string | null;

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

  @ManyToOne(() => HardwareToken, { nullable: true, eager: true })
  @JoinColumn({ name: 'token_id' })
  token!: HardwareToken | null;

  @ManyToOne(() => HardwareToken, { nullable: true, eager: true })
  @JoinColumn({ name: 'test_rebind_source_id' })
  testRebindSourceToken!: HardwareToken | null;

  @Column({
    name: 'test_rebind_source_owner',
    type: 'varchar',
    length: 64,
    nullable: true,
  })
  testRebindSourceOwner!: string | null;

  @Column({
    name: 'test_rebind_source_certificate_serial',
    type: 'varchar',
    length: 256,
    nullable: true,
  })
  testRebindSourceCertificateSerial!: string | null;

  @Column({
    name: 'test_rebind_source_device_serial',
    type: 'varchar',
    length: 256,
    nullable: true,
  })
  testRebindSourceDeviceSerial!: string | null;

  @Column({
    name: 'test_rebind_source_snapshot',
    type: 'jsonb',
    nullable: true,
  })
  testRebindSourceSnapshot!: HardwareTokenBindingSnapshot | null;

  @Column({ name: 'completed_at', type: 'timestamptz', nullable: true })
  completedAt!: Date | null;

  @Column({
    name: 'failure_code',
    type: 'varchar',
    length: 128,
    nullable: true,
  })
  failureCode!: string | null;

  @Column({
    name: 'failure_message',
    type: 'varchar',
    length: 500,
    nullable: true,
  })
  failureMessage!: string | null;
}
