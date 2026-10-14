import {
  IsBase64,
  IsIn,
  IsInt,
  IsString,
  IsUUID,
  Length,
  Max,
  Min,
} from 'class-validator';

export class IssueTrustedDeviceCertificateDto {
  @IsUUID()
  deviceId!: string;

  @IsString()
  @Length(3, 128)
  name!: string;

  @IsIn(['WINDOWS', 'LINUX', 'MACOS', 'OTHER'])
  platform!: 'WINDOWS' | 'LINUX' | 'MACOS' | 'OTHER';

  @IsIn(['SOFTWARE', 'TPM_DECLARED'])
  assuranceLevel!: 'SOFTWARE' | 'TPM_DECLARED';

  @IsString()
  @Length(200, 16384)
  csrPem!: string;

  @IsInt()
  @Min(1)
  @Max(825)
  validityDays = 365;
}

export class ActivateTrustedDeviceDto {
  @IsBase64()
  @Length(16, 4096)
  challenge!: string;

  @IsBase64()
  @Length(16, 8192)
  signature!: string;
}
