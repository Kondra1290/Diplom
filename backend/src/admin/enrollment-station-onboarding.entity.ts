import {
  Column,
  CreateDateColumn,
  Entity,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
} from 'typeorm';

import { EnrollmentStation } from './token-enrollment.entity';

export type EnrollmentStationRequestStatus =
  | 'PENDING_APPROVAL'
  | 'APPROVED'
  | 'REJECTED'
  | 'BOOTSTRAP_READY'
  | 'CSR_RECEIVED'
  | 'CERTIFICATE_ISSUED'
  | 'ACTIVE'
  | 'CANCELLED'
  | 'EXPIRED'
  | 'FAILED';

@Entity({ name: 'enrollment_station_requests' })
export class EnrollmentStationRequest {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ type: 'varchar', length: 128 })
  name!: string;

  @Column({ name: 'host_name', type: 'varchar', length: 255 })
  hostName!: string;

  @Column({ type: 'varchar', length: 500, nullable: true })
  description!: string | null;

  @Column({ type: 'varchar', length: 40 })
  status!: EnrollmentStationRequestStatus;

  @Column({ name: 'requested_by', type: 'varchar', length: 128 })
  requestedBy!: string;

  @Column({
    name: 'administrator_username',
    type: 'varchar',
    length: 128,
  })
  administratorUsername!: string;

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
    name: 'bootstrap_code_hash',
    type: 'varchar',
    length: 128,
    nullable: true,
    select: false,
  })
  bootstrapCodeHash!: string | null;

  @Column({ name: 'bootstrap_expires_at', type: 'timestamptz', nullable: true })
  bootstrapExpiresAt!: Date | null;

  @Column({ name: 'bootstrap_attempts', type: 'integer', default: 0 })
  bootstrapAttempts!: number;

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

  @ManyToOne(() => EnrollmentStation, { nullable: true, eager: true })
  @JoinColumn({ name: 'station_id' })
  station!: EnrollmentStation | null;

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
