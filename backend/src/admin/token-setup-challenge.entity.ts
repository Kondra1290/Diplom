import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryGeneratedColumn,
} from 'typeorm';

import { HardwareToken } from '../auth/hardware-token.entity';

@Entity({ name: 'token_setup_challenges' })
@Index('idx_token_setup_challenges_token_active', [
  'tokenId',
  'consumedAt',
  'expiresAt',
])
@Index('idx_token_setup_challenges_ip_created', ['requestedIp', 'createdAt'])
export class TokenSetupChallenge {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ name: 'token_id', type: 'uuid' })
  tokenId!: string;

  @ManyToOne(() => HardwareToken, { nullable: false, onDelete: 'CASCADE' })
  @JoinColumn({ name: 'token_id' })
  token!: HardwareToken;

  @Column({
    name: 'challenge_hash',
    type: 'varchar',
    length: 128,
    select: false,
  })
  challengeHash!: string;

  @Column({ name: 'expires_at', type: 'timestamptz' })
  expiresAt!: Date;

  @Column({ type: 'integer', default: 0 })
  attempts!: number;

  @Column({ name: 'consumed_at', type: 'timestamptz', nullable: true })
  consumedAt!: Date | null;

  @Column({
    name: 'requested_ip',
    type: 'varchar',
    length: 64,
    nullable: true,
  })
  requestedIp!: string | null;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;
}
