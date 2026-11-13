import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
} from 'typeorm';

import { TrustedDevice } from '../admin/trusted-device.entity';

@Entity({ name: 'trusted_device_sessions' })
@Index('uq_trusted_device_sessions_token_hash', ['tokenHash'], { unique: true })
@Index('idx_trusted_device_sessions_lookup', [
  'username',
  'userCertificateSerial',
  'expiresAt',
])
export class TrustedDeviceSession {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @ManyToOne(() => TrustedDevice, { nullable: false, eager: true })
  @JoinColumn({ name: 'device_id' })
  device!: TrustedDevice;

  @Column({ name: 'token_hash', type: 'varchar', length: 128 })
  tokenHash!: string;

  @Column({ type: 'varchar', length: 128 })
  username!: string;

  @Column({
    name: 'user_certificate_serial',
    type: 'varchar',
    length: 256,
  })
  userCertificateSerial!: string;

  @Column({ name: 'source_ip', type: 'varchar', length: 64, nullable: true })
  sourceIp!: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @Column({ name: 'expires_at', type: 'timestamptz' })
  expiresAt!: Date;

  @Column({ name: 'last_seen_at', type: 'timestamptz' })
  lastSeenAt!: Date;

  @Column({ name: 'presence_required', type: 'boolean', default: false })
  presenceRequired!: boolean;

  @Column({
    name: 'presence_token_hash',
    type: 'varchar',
    length: 128,
    nullable: true,
    select: false,
  })
  presenceTokenHash!: string | null;

  @Column({
    name: 'presence_last_confirmed_at',
    type: 'timestamptz',
    nullable: true,
  })
  presenceLastConfirmedAt!: Date | null;

  @Column({
    name: 'presence_expires_at',
    type: 'timestamptz',
    nullable: true,
  })
  presenceExpiresAt!: Date | null;

  @Column({ name: 'revoked_at', type: 'timestamptz', nullable: true })
  revokedAt!: Date | null;
}
