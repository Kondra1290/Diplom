import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  PrimaryGeneratedColumn,
} from 'typeorm';

export type JitAccountLeaseStatus = 'ACTIVE' | 'REVOKED' | 'EXPIRED' | 'ERROR';

@Entity({ name: 'jit_account_leases' })
@Index('idx_jit_account_leases_active', ['status', 'expiresAt'])
@Index('uq_jit_account_leases_active_target', ['targetUsername'], {
  unique: true,
  where: `"status" IN ('ACTIVE', 'ERROR')`,
})
export class JitAccountLease {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ name: 'correlation_id', type: 'uuid', unique: true })
  correlationId!: string;

  @Column({ name: 'resource_code', type: 'varchar', length: 128 })
  resourceCode!: string;

  @Column({ name: 'owner_username', type: 'varchar', length: 128 })
  ownerUsername!: string;

  @Column({
    name: 'target_username',
    type: 'varchar',
    length: 128,
  })
  targetUsername!: string;

  @Column({ name: 'inherited_role', type: 'varchar', length: 128 })
  inheritedRole!: string;

  @Column({ type: 'varchar', length: 32, default: 'ACTIVE' })
  status!: JitAccountLeaseStatus;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @Column({ name: 'expires_at', type: 'timestamptz' })
  expiresAt!: Date;

  @Column({ name: 'revoked_at', type: 'timestamptz', nullable: true })
  revokedAt!: Date | null;

  @Column({ name: 'last_error', type: 'varchar', length: 1000, nullable: true })
  lastError!: string | null;
}
