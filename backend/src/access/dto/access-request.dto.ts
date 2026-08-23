import {
  IsIn,
  IsNotEmpty,
  IsOptional,
  IsString,
  IsUUID,
  MaxLength,
} from 'class-validator';

export class AccessRequestDto {
  @IsString()
  @IsNotEmpty()
  resource!: string;

  @IsIn(['open_session'])
  action!: 'open_session';

  @IsOptional()
  @IsString()
  @MaxLength(1000)
  justification?: string;

  @IsOptional()
  @IsUUID('4')
  approvalId?: string;
}
