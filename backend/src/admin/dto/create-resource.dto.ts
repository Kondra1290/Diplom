import {
  IsBoolean,
  IsIn,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  MinLength,
} from 'class-validator';

export class CreateResourceDto {
  @IsString()
  @MinLength(2)
  @MaxLength(128)
  @Matches(/^[a-z0-9][a-z0-9._-]*$/)
  code!: string;

  @IsString()
  @MinLength(2)
  @MaxLength(255)
  name!: string;

  @IsOptional()
  @IsString()
  @MaxLength(2000)
  description?: string;

  @IsString()
  @MinLength(1)
  @MaxLength(128)
  @Matches(/^[A-Za-z0-9_-]+$/)
  vaultMount!: string;

  @IsString()
  @MinLength(1)
  @MaxLength(512)
  @Matches(/^(?!\/)(?!.*\/\/)[A-Za-z0-9._/-]+$/)
  vaultPath!: string;

  @IsOptional()
  @IsIn(['read_secret'])
  allowedAction?: 'read_secret';

  @IsOptional()
  @IsBoolean()
  active?: boolean;
}
