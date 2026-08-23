import { Column, Entity, PrimaryColumn } from 'typeorm';

export type CredentialRotationStatus =
  | 'RUNNING'
  | 'SUCCEEDED'
  | 'FAILED'
  | 'RECOVERY_REQUIRED'
  | 'MANUAL_RECOVERY_REQUIRED'
  | 'RECOVERED';

export type CredentialRotationPhase =
  | 'PREPARE'
  | 'TARGET_CHANGED'
  | 'VERIFIED'
  | 'VAULT_COMMITTED'
  | 'SUCCESS'
  | 'ROLLED_BACK'
  | 'OUT_OF_SYNC';

export interface CredentialRotationRecoveryItem {
  targetPath: string;
  stagedPath: string;
  previousVersion: number;
}

@Entity({ name: 'credential_rotation_jobs' })
export class CredentialRotationJob {
  @PrimaryColumn({ type: 'uuid' })
  id!: string;

  @Column({ name: 'resource_id', type: 'integer' })
  resourceId!: number;

  @Column({ name: 'resource_code', type: 'varchar', length: 128 })
  resourceCode!: string;

  @Column({ name: 'credential_reference_id', type: 'uuid' })
  credentialReferenceId!: string;

  @Column({ name: 'actor_username', type: 'varchar', length: 255 })
  actorUsername!: string;

  @Column({ type: 'varchar', length: 32 })
  status!: CredentialRotationStatus;

  @Column({ type: 'varchar', length: 32 })
  phase!: CredentialRotationPhase;

  @Column({ name: 'previous_vault_version', type: 'integer', nullable: true })
  previousVaultVersion!: number | null;

  @Column({ name: 'new_vault_version', type: 'integer', nullable: true })
  newVaultVersion!: number | null;

  @Column({ name: 'error_code', type: 'varchar', length: 64, nullable: true })
  errorCode!: string | null;

  @Column({ type: 'varchar', length: 500, nullable: true })
  message!: string | null;

  @Column({ name: 'resource_was_active', type: 'boolean' })
  resourceWasActive!: boolean;

  @Column({ name: 'started_at', type: 'timestamptz' })
  startedAt!: Date;

  @Column({ name: 'completed_at', type: 'timestamptz', nullable: true })
  completedAt!: Date | null;

  @Column({
    name: 'last_recovery_attempt_at',
    type: 'timestamptz',
    nullable: true,
  })
  lastRecoveryAttemptAt!: Date | null;

  @Column({ name: 'recovery_attempts', type: 'integer', default: 0 })
  recoveryAttempts!: number;

  @Column({ name: 'recovery_context', type: 'jsonb', nullable: true })
  recoveryContext!: CredentialRotationRecoveryItem[] | null;
}
