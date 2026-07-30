import { IsString, MaxLength, MinLength } from 'class-validator';

export class RestoreClientCertificateDto {
  @IsString()
  @MinLength(1)
  @MaxLength(128)
  serialNumber!: string;
}
