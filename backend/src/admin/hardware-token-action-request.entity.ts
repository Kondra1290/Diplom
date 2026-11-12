import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
} from 'typeorm';

import { HardwareToken } from '../auth/hardware-token.entity';

export type HardwareTokenAction = 'SUSPEND' | 'RESTORE' | 'REVOKE';
export type HardwareTokenActionRequestStatus =
  'PENDING' | 'APPROVED' | 'REJECTED' | 'CANCELLED';

@Entity({ name: 'hardware_token_action_requests' })
@Index('uq_hardware_token_action_request_pending', ['tokenId'], {
  unique: true,
  where: `status = 'PENDING'`,
})
export class HardwareTokenActionRequest {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ name: 'token_id', type: 'uuid' })
  tokenId!: string;

  @ManyToOne(() => HardwareToken, { eager: true, onDelete: 'RESTRICT' })
  @JoinColumn({ name: 'token_id' })
  token!: HardwareToken;

  @Column({ type: 'varchar', length: 16 })
  action!: HardwareTokenAction;

  @Column({ type: 'varchar', length: 16, default: 'PENDING' })
  status!: HardwareTokenActionRequestStatus;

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
