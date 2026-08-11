import { IsString, Matches, MaxLength, MinLength } from 'class-validator';

export class RevokeClientCertificateDto {
  @IsString()
  @MinLength(1)
  @MaxLength(128)
  @Matches(/^[A-Fa-f0-9:]+$/)
  serialNumber!: string;
}
