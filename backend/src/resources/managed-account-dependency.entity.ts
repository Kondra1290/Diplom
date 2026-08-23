import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryColumn,
  UpdateDateColumn,
} from 'typeorm';

import { CredentialReference } from './credential-reference.entity';

export type ManagedAccountDependencyStatus = 'UNKNOWN' | 'OK' | 'FAILED';

@Entity({ name: 'managed_account_dependencies' })
@Index('idx_managed_account_dependencies_reference', ['credentialReferenceId'])
export class ManagedAccountDependency {
  @PrimaryColumn({ type: 'uuid' })
  id!: string;

  @Column({ name: 'credential_reference_id', type: 'uuid' })
  credentialReferenceId!: string;

  @ManyToOne(() => CredentialReference, {
    nullable: false,
    onDelete: 'CASCADE',
  })
  @JoinColumn({ name: 'credential_reference_id' })
  credentialReference!: CredentialReference;

  @Column({ name: 'dependency_type', type: 'varchar', length: 64 })
  dependencyType!: string;

  @Column({ type: 'varchar', length: 512 })
  target!: string;

  @Column({ type: 'boolean', default: true })
  enabled!: boolean;

  @Column({ name: 'last_verified_at', type: 'timestamptz', nullable: true })
  lastVerifiedAt!: Date | null;

  @Column({ name: 'verification_status', type: 'varchar', length: 32 })
  verificationStatus!: ManagedAccountDependencyStatus;

  @Column({
    name: 'verification_error',
    type: 'varchar',
    length: 500,
    nullable: true,
  })
  verificationError!: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
