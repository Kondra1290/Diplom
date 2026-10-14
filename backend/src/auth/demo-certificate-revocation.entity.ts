import { Column, CreateDateColumn, Entity, PrimaryColumn } from 'typeorm';

@Entity({ name: 'demo_client_certificate_revocations' })
export class DemoCertificateRevocation {
  @PrimaryColumn({ name: 'serial_number', type: 'varchar', length: 128 })
  serialNumber!: string;

  @Column({ name: 'common_name', type: 'varchar', length: 128, nullable: true })
  commonName!: string | null;

  @Column({ type: 'text', nullable: true })
  reason!: string | null;

  @Column({ type: 'boolean', default: true })
  active!: boolean;

  @Column({
    name: 'lifecycle_status',
    type: 'varchar',
    length: 32,
    default: 'REVOKED',
  })
  lifecycleStatus!: 'REVOKED' | 'SUSPENDED' | 'RESTORED';

  @CreateDateColumn({ name: 'revoked_at', type: 'timestamptz' })
  revokedAt!: Date;

  @Column({ name: 'restored_at', type: 'timestamptz', nullable: true })
  restoredAt!: Date | null;

  @Column({ name: 'last_suspended_at', type: 'timestamptz', nullable: true })
  lastSuspendedAt!: Date | null;

  @Column({ name: 'last_restored_at', type: 'timestamptz', nullable: true })
  lastRestoredAt!: Date | null;

  @Column({ name: 'certificate_bound_at', type: 'timestamptz', nullable: true })
  certificateBoundAt!: Date | null;

  @Column({ name: 'certificate_valid_to', type: 'timestamptz', nullable: true })
  certificateValidTo!: Date | null;
}
