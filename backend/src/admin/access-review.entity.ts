import {
  Column,
  CreateDateColumn,
  Entity,
  Index,
  JoinColumn,
  ManyToOne,
  OneToMany,
  PrimaryGeneratedColumn,
} from 'typeorm';

export type AccessReviewCampaignStatus = 'OPEN' | 'COMPLETED';
export type AccessReviewDecision = 'PENDING' | 'CONFIRMED' | 'REVOKE_REQUIRED';

@Entity({ name: 'access_review_campaigns' })
export class AccessReviewCampaign {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ type: 'varchar', length: 24, default: 'OPEN' })
  status!: AccessReviewCampaignStatus;

  @Column({ name: 'created_by', type: 'varchar', length: 128 })
  createdBy!: string;

  @CreateDateColumn({ name: 'created_at', type: 'timestamptz' })
  createdAt!: Date;

  @Column({ name: 'due_at', type: 'timestamptz' })
  dueAt!: Date;

  @Column({ name: 'completed_at', type: 'timestamptz', nullable: true })
  completedAt!: Date | null;

  @OneToMany(() => AccessReviewItem, (item) => item.campaign, { eager: true })
  items!: AccessReviewItem[];
}

@Entity({ name: 'access_review_items' })
@Index(['campaignId', 'decision'])
export class AccessReviewItem {
  @PrimaryGeneratedColumn('uuid')
  id!: string;

  @Column({ name: 'campaign_id', type: 'uuid' })
  campaignId!: string;

  @ManyToOne(() => AccessReviewCampaign, (campaign) => campaign.items, {
    onDelete: 'CASCADE',
  })
  @JoinColumn({ name: 'campaign_id' })
  campaign!: AccessReviewCampaign;

  @Column({ name: 'policy_id', type: 'uuid', nullable: true })
  policyId!: string | null;

  @Column({ type: 'varchar', length: 64 })
  username!: string;

  @Column({ name: 'resource_code', type: 'varchar', length: 128 })
  resourceCode!: string;

  @Column({ type: 'varchar', length: 24, default: 'PENDING' })
  decision!: AccessReviewDecision;

  @Column({ name: 'reviewed_by', type: 'varchar', length: 128, nullable: true })
  reviewedBy!: string | null;

  @Column({ name: 'reviewed_at', type: 'timestamptz', nullable: true })
  reviewedAt!: Date | null;

  @Column({ type: 'varchar', length: 1000, nullable: true })
  comment!: string | null;
}
