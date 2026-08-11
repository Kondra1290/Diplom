import {
  IsBoolean,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  MinLength,
} from 'class-validator';

export class CreateLdapUserDto {
  @IsString()
  @Matches(/^[a-z][a-z0-9._-]{2,63}$/)
  username!: string;

  @IsString()
  @MinLength(2)
  @MaxLength(255)
  displayName!: string;

  @IsString()
  @MinLength(1)
  @MaxLength(128)
  surname!: string;

  @IsOptional()
  @IsBoolean()
  employee?: boolean;

  @IsOptional()
  @IsBoolean()
  grafanaUser?: boolean;

  @IsOptional()
  @IsBoolean()
  administrator?: boolean;
}
