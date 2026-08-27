import { IsIn, IsOptional, IsString, MaxLength } from 'class-validator';

export class AccessReviewDecisionDto {
  @IsIn(['CONFIRMED', 'REVOKE_REQUIRED'])
  decision!: 'CONFIRMED' | 'REVOKE_REQUIRED';

  @IsOptional()
  @IsString()
  @MaxLength(1000)
  comment?: string;
}
