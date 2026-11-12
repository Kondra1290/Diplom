import {
  Column,
  CreateDateColumn,
  Entity,
  JoinColumn,
  OneToOne,
  PrimaryGeneratedColumn,
} from 'typeorm';

import { TrustedDeviceEnrollment } from './trusted-device-enrollment.entity';

export type TrustedDeviceEnrollmentRequestStatus =
  | 'PENDING'
  | 'APPROVED'
  | 'REJECTED'
  | 'CANCELLED'
  | 'PACKAGE_ISSUED'
  | 'COMPLETED'
  | 'EXPIRED'
  | 'FAILED';

@Entity({ name: 'trusted_device_enrollment_requests' })
export class TrustedDeviceEnrollmentRequest {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ name: 'device_name', type: 'varchar', length: 128 })
  deviceName!: string;

  @Column({ type: 'varchar', length: 32 })
  platform!: 'WINDOWS' | 'LINUX' | 'MACOS' | 'OTHER';

  @Column({ name: 'validity_days', type: 'integer' })
  validityDays!: number;

  @Column({ type: 'varchar', length: 1000 })
  justification!: string;

  @Column({
    name: 'inventory_number',
    type: 'varchar',
    length: 128,
    nullable: true,
  })
  inventoryNumber!: string | null;

  @Column({ type: 'varchar', length: 32, default: 'PENDING' })
  status!: TrustedDeviceEnrollmentRequestStatus;

  @Column({ name: 'requested_by', type: 'varchar', length: 128 })
  requestedBy!: string;

  @CreateDateColumn({ name: 'requested_at', type: 'timestamptz' })
  requestedAt!: Date;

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

  @Column({ name: 'enrollment_id', type: 'uuid', nullable: true, unique: true })
  enrollmentId!: string | null;

  @OneToOne(() => TrustedDeviceEnrollment, {
    nullable: true,
    eager: true,
    onDelete: 'RESTRICT',
  })
  @JoinColumn({ name: 'enrollment_id' })
  enrollment!: TrustedDeviceEnrollment | null;

  @Column({ name: 'package_issued_at', type: 'timestamptz', nullable: true })
  packageIssuedAt!: Date | null;

  @Column({
    name: 'package_sha256',
    type: 'varchar',
    length: 64,
    nullable: true,
  })
  packageSha256!: string | null;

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
