import { IsString, MaxLength, MinLength } from 'class-validator';

export class RevokeClientCertificateDto {
  @IsString()
  @MinLength(64)
  @MaxLength(32_768)
  certificatePem!: string;

  @IsString()
  @MinLength(3)
  @MaxLength(500)
  reason!: string;
}
