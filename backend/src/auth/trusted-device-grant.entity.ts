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

@Entity({ name: 'trusted_device_auth_grants' })
@Index('uq_trusted_device_auth_grants_token_hash', ['tokenHash'], {
  unique: true,
})
@Index('idx_trusted_device_auth_grants_expiry', ['expiresAt'])
export class TrustedDeviceAuthGrant {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @ManyToOne(() => TrustedDevice, { nullable: false, eager: true })
  @JoinColumn({ name: 'device_id' })
  device!: TrustedDevice;

  @Column({ name: 'token_hash', type: 'varchar', length: 128 })
  tokenHash!: string;

  @Column({
    name: 'device_certificate_serial',
    type: 'varchar',
    length: 256,
  })
  deviceCertificateSerial!: string;

  @Column({ name: 'source_ip', type: 'varchar', length: 64, nullable: true })
  sourceIp!: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @Column({ name: 'expires_at', type: 'timestamptz' })
  expiresAt!: Date;

  @Column({ name: 'consumed_at', type: 'timestamptz', nullable: true })
  consumedAt!: Date | null;

  @Column({
    name: 'consumed_by_username',
    type: 'varchar',
    length: 128,
    nullable: true,
  })
  consumedByUsername!: string | null;

  @Column({
    name: 'consumed_by_certificate_serial',
    type: 'varchar',
    length: 256,
    nullable: true,
  })
  consumedByCertificateSerial!: string | null;
}
