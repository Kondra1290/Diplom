import {
  IsBoolean,
  IsOptional,
  IsString,
  MaxLength,
  MinLength,
} from 'class-validator';

export class RequestResourcePolicyChangeDto {
  @IsBoolean()
  approvalRequired!: boolean;

  @IsString()
  @MinLength(10)
  @MaxLength(1000)
  justification!: string;
}

export class DecideResourcePolicyChangeDto {
  @IsOptional()
  @IsString()
  @MaxLength(1000)
  comment?: string;
}
