import {
  ArrayMaxSize,
  ArrayMinSize,
  ArrayUnique,
  IsBoolean,
  IsArray,
  IsIn,
  IsInt,
  IsNotEmpty,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  Max,
  Min,
  MinLength,
  ValidateNested,
} from 'class-validator';
import { Type } from 'class-transformer';

export class LdapUserAccessPolicyDto {
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(32)
  @IsString({ each: true })
  @MaxLength(64, { each: true })
  allowedCidrs!: string[];

  @IsString()
  @MaxLength(128)
  timezone!: string;

  @IsInt()
  @Min(0)
  @Max(23)
  startHour!: number;

  @IsInt()
  @Min(1)
  @Max(24)
  endHour!: number;

  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(7)
  @IsIn(
    [
      'Monday',
      'Tuesday',
      'Wednesday',
      'Thursday',
      'Friday',
      'Saturday',
      'Sunday',
    ],
    { each: true },
  )
  allowedWeekdays!: string[];
}

export class LdapUserResourceAccessDto {
  @IsString()
  @Matches(/^[a-z0-9][a-z0-9._-]*$/)
  @MaxLength(128)
  resourceCode!: string;

  @IsOptional()
  @IsString()
  @Matches(
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
  )
  credentialReferenceId?: string;

  @IsIn(['standard', 'read_only', 'read_write'])
  accessLevel!: 'standard' | 'read_only' | 'read_write';

  @IsOptional()
  @ValidateNested()
  @Type(() => LdapUserAccessPolicyDto)
  accessPolicy?: LdapUserAccessPolicyDto;
}

export class CreateLdapUserDto {
  @IsString()
  @IsNotEmpty()
  @MaxLength(64)
  @Matches(/^[A-Za-z0-9]+$/, {
    message: 'Пользователь может содержать только латинские буквы и цифры',
  })
  username!: string;

  @IsString()
  @IsNotEmpty()
  @MinLength(1)
  @MaxLength(128)
  @Matches(/^[A-Za-zА-Яа-яЁё]+$/, {
    message: 'Имя может содержать только кириллические или латинские буквы',
  })
  firstName!: string;

  @IsOptional()
  @IsString()
  @MinLength(1)
  @MaxLength(128)
  @Matches(/^[A-Za-zА-Яа-яЁё]+$/, {
    message:
      'Отчество может содержать только кириллические или латинские буквы',
  })
  middleName?: string;

  @IsString()
  @IsNotEmpty()
  @MinLength(1)
  @MaxLength(128)
  @Matches(/^[A-Za-zА-Яа-яЁё]+$/, {
    message: 'Фамилия может содержать только кириллические или латинские буквы',
  })
  surname!: string;

  @IsArray()
  @ArrayMaxSize(100)
  @ArrayUnique(
    (assignment: LdapUserResourceAccessDto) => assignment.resourceCode,
  )
  @ValidateNested({ each: true })
  @Type(() => LdapUserResourceAccessDto)
  resourceAccesses!: LdapUserResourceAccessDto[];

  @IsOptional()
  @IsBoolean()
  systemAdministrator?: boolean;

  @IsOptional()
  @IsBoolean()
  employee?: boolean;

  @IsOptional()
  @IsBoolean()
  grafanaUser?: boolean;

  @IsOptional()
  @IsBoolean()
  administrator?: boolean;

  @IsOptional()
  @IsIn(['none', 'read_only', 'read_write'])
  postgresAccess?: 'none' | 'read_only' | 'read_write';
}
