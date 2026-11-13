import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  PrimaryGeneratedColumn,
} from 'typeorm';

export type AccessApprovalStatus =
  'PENDING' | 'APPROVED' | 'RESERVED' | 'REJECTED' | 'CONSUMED' | 'EXPIRED';

@Entity({ name: 'access_approvals' })
@Index('idx_access_approvals_requester', ['requesterUsername', 'requestedAt'])
@Index('idx_access_approvals_pending', ['status', 'requestedAt'])
export class AccessApproval {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ name: 'correlation_id', type: 'uuid', unique: true })
  correlationId!: string;

  @Column({ name: 'requester_username', type: 'varchar', length: 128 })
  requesterUsername!: string;

  @Column({ name: 'resource_code', type: 'varchar', length: 128 })
  resourceCode!: string;

  @Column({ type: 'varchar', length: 1000 })
  justification!: string;

  @Column({ type: 'varchar', length: 32, default: 'PENDING' })
  status!: AccessApprovalStatus;

  @CreateDateColumn({ name: 'requested_at', type: 'timestamptz' })
  requestedAt!: Date;

  @Column({ name: 'expires_at', type: 'timestamptz' })
  expiresAt!: Date;

  @Column({ name: 'decided_at', type: 'timestamptz', nullable: true })
  decidedAt!: Date | null;

  @Column({ name: 'decided_by', type: 'varchar', length: 128, nullable: true })
  decidedBy!: string | null;

  @Column({
    name: 'decision_comment',
    type: 'varchar',
    length: 1000,
    nullable: true,
  })
  decisionComment!: string | null;

  @Column({ name: 'consumed_at', type: 'timestamptz', nullable: true })
  consumedAt!: Date | null;

  @Column({ name: 'reservation_id', type: 'uuid', nullable: true })
  reservationId!: string | null;

  @Column({ name: 'reserved_at', type: 'timestamptz', nullable: true })
  reservedAt!: Date | null;

  @Column({
    name: 'reservation_expires_at',
    type: 'timestamptz',
    nullable: true,
  })
  reservationExpiresAt!: Date | null;
}
