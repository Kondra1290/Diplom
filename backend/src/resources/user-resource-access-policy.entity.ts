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

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
