import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  PrimaryGeneratedColumn,
  UpdateDateColumn,
} from 'typeorm';

@Entity({ name: 'user_resource_access_policies' })
@Index(['username', 'resourceCode'], { unique: true })
export class UserResourceAccessPolicy {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ type: 'varchar', length: 64 })
  username!: string;

  @Column({ name: 'resource_code', type: 'varchar', length: 128 })
  resourceCode!: string;

  @Column({ name: 'credential_reference_id', type: 'uuid', nullable: true })
  credentialReferenceId!: string | null;

  @Column({ name: 'allowed_cidrs', type: 'jsonb' })
  allowedCidrs!: string[];

  @Column({ type: 'varchar', length: 128 })
  timezone!: string;

  @Column({ name: 'start_hour', type: 'integer' })
  startHour!: number;

  @Column({ name: 'end_hour', type: 'integer' })
  endHour!: number;

  @Column({ name: 'allowed_weekdays', type: 'jsonb' })
  allowedWeekdays!: string[];

  @Column({ name: 'assigned_at', type: 'timestamptz' })
  assignedAt!: Date;

  @Column({ name: 'assigned_by', type: 'varchar', length: 128 })
  assignedBy!: string;

  @Column({ name: 'last_reviewed_at', type: 'timestamptz', nullable: true })
  lastReviewedAt!: Date | null;

  @Column({
    name: 'last_reviewed_by',
    type: 'varchar',
    length: 128,
    nullable: true,
  })
  lastReviewedBy!: string | null;

  @Column({ name: 'review_due_at', type: 'timestamptz' })
  reviewDueAt!: Date;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
