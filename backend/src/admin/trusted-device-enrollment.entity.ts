import {
  Column,
  CreateDateColumn,
  Entity,
  PrimaryGeneratedColumn,
} from 'typeorm';

export type TrustedDeviceEnrollmentStatus =
  | 'READY'
  | 'CERTIFICATE_ISSUED'
  | 'INSTALLATION_PENDING'
  | 'COMPLETED'
  | 'FAILED'
  | 'EXPIRED';

@Entity({ name: 'trusted_device_enrollments' })
export class TrustedDeviceEnrollment {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ name: 'device_id', type: 'uuid', unique: true })
  deviceId!: string;

  @Column({ name: 'device_name', type: 'varchar', length: 128 })
  deviceName!: string;

  @Column({ type: 'varchar', length: 32 })
  status!: TrustedDeviceEnrollmentStatus;

  @Column({ name: 'validity_days', type: 'integer' })
  validityDays!: number;

  @Column({ name: 'requested_by', type: 'varchar', length: 128 })
  requestedBy!: string;

  @CreateDateColumn({ name: 'requested_at', type: 'timestamptz' })
  requestedAt!: Date;

  @Column({ name: 'expires_at', type: 'timestamptz' })
  expiresAt!: Date;

  @Column({
    name: 'ticket_secret_hash',
    type: 'varchar',
    length: 128,
    select: false,
  })
  ticketSecretHash!: string;

  @Column({ name: 'ticket_consumed_at', type: 'timestamptz', nullable: true })
  ticketConsumedAt!: Date | null;

  @Column({
    name: 'run_secret_hash',
    type: 'varchar',
    length: 128,
    nullable: true,
    select: false,
  })
  runSecretHash!: string | null;

  @Column({
    name: 'report_secret_hash',
    type: 'varchar',
    length: 128,
    nullable: true,
    select: false,
  })
  reportSecretHash!: string | null;

  @Column({ name: 'claimed_ip', type: 'varchar', length: 64, nullable: true })
  claimedIp!: string | null;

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
