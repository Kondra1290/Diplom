import { IsBoolean, IsOptional } from 'class-validator';

export class RotateCredentialDto {
  @IsOptional()
  @IsBoolean()
  confirmPrivileged?: boolean;
}
