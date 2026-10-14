import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  PrimaryGeneratedColumn,
} from 'typeorm';

export type ResourcePolicyChangeStatus =
  'PENDING' | 'APPROVED' | 'REJECTED' | 'CANCELLED';

@Entity({ name: 'resource_approval_policy_changes' })
@Index('uq_resource_policy_change_pending', ['resourceCode'], {
  unique: true,
  where: `status = 'PENDING'`,
})
export class ResourcePolicyChange {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ name: 'resource_code', type: 'varchar', length: 128 })
  resourceCode!: string;

  @Column({ name: 'requested_approval_required', type: 'boolean' })
  requestedApprovalRequired!: boolean;

  @Column({ type: 'varchar', length: 1000 })
  justification!: string;

  @Column({ type: 'varchar', length: 32, default: 'PENDING' })
  status!: ResourcePolicyChangeStatus;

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
