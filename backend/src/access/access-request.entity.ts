import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  PrimaryColumn,
} from 'typeorm';

import { Resource } from '../resources/resource.entity';

export type AccessRequestStatus =
  'PENDING' | 'ALLOWED' | 'DENIED' | 'ACTIVE' | 'CLOSED' | 'ERROR';

@Entity({ name: 'access_requests' })
@Index('idx_access_requests_requested_at', ['requestedAt'])
@Index('idx_access_requests_actor_username', ['actorUsername'])
export class AccessRequest {
  @PrimaryColumn({ name: 'correlation_id', type: 'uuid' })
  correlationId!: string;

  @ManyToOne(() => Resource, { eager: true, nullable: false })
  @JoinColumn({ name: 'resource_id' })
  resource!: Resource;

  @CreateDateColumn({ name: 'requested_at', type: 'timestamptz' })
  requestedAt!: Date;

  @Column({ name: 'decided_at', type: 'timestamptz', nullable: true })
  decidedAt!: Date | null;

  @Column({ name: 'actor_username', type: 'varchar', length: 128 })
  actorUsername!: string;

  @Column({
    name: 'actor_role',
    type: 'varchar',
    length: 64,
    nullable: true,
  })
  actorRole!: string | null;

  @Column({ name: 'actor_groups', type: 'text', nullable: true })
  actorGroups!: string | null;

  @Column({ type: 'varchar', length: 64 })
  action!: string;

  @Column({ type: 'varchar', length: 32 })
  status!: AccessRequestStatus;

  @Column({
    name: 'ip_address',
    type: 'varchar',
    length: 64,
    nullable: true,
  })
  ipAddress!: string | null;
}
