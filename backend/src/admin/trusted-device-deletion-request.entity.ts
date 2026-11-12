import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
} from 'typeorm';

import { TrustedDevice } from './trusted-device.entity';

export type TrustedDeviceDeletionRequestStatus =
  'PENDING' | 'APPROVED' | 'REJECTED' | 'CANCELLED';

@Entity({ name: 'trusted_device_deletion_requests' })
@Index('uq_trusted_device_deletion_request_pending', ['deviceId'], {
  unique: true,
  where: `status = 'PENDING'`,
})
export class TrustedDeviceDeletionRequest {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ name: 'device_id', type: 'uuid' })
  deviceId!: string;

  @ManyToOne(() => TrustedDevice, { eager: true, onDelete: 'RESTRICT' })
  @JoinColumn({ name: 'device_id' })
  device!: TrustedDevice;

  @Column({ type: 'varchar', length: 16, default: 'PENDING' })
  status!: TrustedDeviceDeletionRequestStatus;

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
}
