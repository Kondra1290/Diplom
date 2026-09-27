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
} from '../auth/hardware-token.entity';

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

@Entity({ name: 'enrollment_stations' })
export class EnrollmentStation {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ type: 'varchar', length: 128 })
  name!: string;

  @Column({
    name: 'certificate_serial',
    type: 'varchar',
    length: 256,
    unique: true,
  })
  certificateSerial!: string;

  @Column({ type: 'boolean', default: true })
  active!: boolean;

  @Column({ name: 'created_by', type: 'varchar', length: 128 })
  createdBy!: string;

  @Column({
    name: 'administrator_username',
    type: 'varchar',
    length: 128,
  })
  administratorUsername!: string;

  @Column({
    name: 'registered_ip_address',
    type: 'varchar',
    length: 64,
    nullable: true,
  })
  registeredIpAddress!: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @Column({ name: 'disabled_at', type: 'timestamptz', nullable: true })
  disabledAt!: Date | null;
}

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

  @ManyToOne(() => EnrollmentStation, { nullable: true, eager: true })
  @JoinColumn({ name: 'station_id' })
  station!: EnrollmentStation | null;

  @Column({
    name: 'station_authorized_at',
    type: 'timestamptz',
    nullable: true,
  })
  stationAuthorizedAt!: Date | null;

  @Column({
    name: 'station_authorization_expires_at',
    type: 'timestamptz',
    nullable: true,
  })
  stationAuthorizationExpiresAt!: Date | null;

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
