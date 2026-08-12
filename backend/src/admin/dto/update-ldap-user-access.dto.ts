import {
  ArrayMaxSize,
  ArrayUnique,
  IsArray,
  ValidateNested,
} from 'class-validator';
import { Type } from 'class-transformer';

import { LdapUserResourceAccessDto } from './create-ldap-user.dto';

export class UpdateLdapUserAccessDto {
  @IsArray()
  @ArrayMaxSize(100)
  @ArrayUnique(
    (assignment: LdapUserResourceAccessDto) => assignment.resourceCode,
  )
  @ValidateNested({ each: true })
  @Type(() => LdapUserResourceAccessDto)
  resourceAccesses!: LdapUserResourceAccessDto[];
}
