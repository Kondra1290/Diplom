import {
  IsIn,
  IsNotEmpty,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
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
  @Matches(/^[^<>]*$/u, {
    message: 'Обоснование не должно содержать HTML-разметку',
  })
  justification?: string;

  @IsOptional()
  @IsUUID('4')
  approvalId?: string;
}
