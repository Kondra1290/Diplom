import {
  Column,
  CreateDateColumn,
  Entity,
  PrimaryGeneratedColumn,
  UpdateDateColumn,
} from 'typeorm';

@Entity({ name: 'resources' })
export class Resource {
  @PrimaryGeneratedColumn()
  id!: number;

  @Column({ type: 'varchar', length: 128, unique: true })
  code!: string;

  @Column({ type: 'varchar', length: 255 })
  name!: string;

  @Column({ type: 'text', nullable: true })
  description!: string | null;

  // Transient values populated from the protected credential reference.
  vaultMount!: string;

  vaultPath!: string;

  @Column({ name: 'credential_reference_id', type: 'uuid' })
  credentialReferenceId!: string;

  @Column({
    name: 'allowed_action',
    type: 'varchar',
    length: 64,
    default: 'open_session',
  })
  allowedAction!: string;

  @Column({
    name: 'connector_type',
    type: 'varchar',
    length: 64,
    default: 'http_basic',
  })
  connectorType!: string;

  @Column({ name: 'target_url', type: 'text', nullable: true })
  targetUrl!: string | null;

  @Column({
    name: 'session_ttl_seconds',
    type: 'integer',
    default: 300,
  })
  sessionTtlSeconds!: number;

  @Column({ type: 'boolean', default: true })
  active!: boolean;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @UpdateDateColumn({ name: 'updated_at', type: 'timestamptz' })
  updatedAt!: Date;
}
