import {
  ArrayMaxSize,
  ArrayUnique,
  IsBoolean,
  IsArray,
  IsIn,
  IsNotEmpty,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  MinLength,
  ValidateNested,
} from 'class-validator';
import { Type } from 'class-transformer';

export class LdapUserResourceAccessDto {
  @IsString()
  @Matches(/^[a-z0-9][a-z0-9._-]*$/)
  @MaxLength(128)
  resourceCode!: string;

  @IsIn(['standard', 'read_only', 'read_write'])
  accessLevel!: 'standard' | 'read_only' | 'read_write';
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
