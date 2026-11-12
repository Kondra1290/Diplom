import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  PrimaryGeneratedColumn,
} from 'typeorm';

export type ClientCertificateAction = 'SUSPEND' | 'RESTORE' | 'REVOKE';
export type ClientCertificateActionRequestStatus =
  'PENDING' | 'APPROVED' | 'REJECTED' | 'CANCELLED';

@Entity({ name: 'client_certificate_action_requests' })
@Index('uq_client_certificate_action_request_pending', ['certificateSerial'], {
  unique: true,
  where: `status = 'PENDING'`,
})
export class ClientCertificateActionRequest {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ name: 'certificate_serial', type: 'varchar', length: 128 })
  certificateSerial!: string;

  @Column({ name: 'owner_username', type: 'varchar', length: 128 })
  ownerUsername!: string;

  @Column({ type: 'varchar', length: 16 })
  action!: ClientCertificateAction;

  @Column({ type: 'varchar', length: 16, default: 'PENDING' })
  status!: ClientCertificateActionRequestStatus;

  @Column({ name: 'requested_by', type: 'varchar', length: 128 })
  requestedBy!: string;

  @CreateDateColumn({ name: 'requested_at', type: 'timestamptz' })
  requestedAt!: Date;

  @Column({ name: 'decided_by', type: 'varchar', length: 128, nullable: true })
  decidedBy!: string | null;

  @Column({ name: 'decided_at', type: 'timestamptz', nullable: true })
  decidedAt!: Date | null;

  @Column({
    name: 'decision_comment',
    type: 'varchar',
    length: 1000,
    nullable: true,
  })
  decisionComment!: string | null;
}
