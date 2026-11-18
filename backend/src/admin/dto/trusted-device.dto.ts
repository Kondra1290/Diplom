import {
  IsBase64,
  IsIn,
  IsInt,
  IsString,
  IsUUID,
  Length,
  Max,
  MaxLength,
  Min,
  IsOptional,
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

  @IsOptional()
  @IsString()
  @Length(200, 16384)
  localAgentCsrPem?: string;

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

export class IssueLocalAgentServerCertificateDto {
  @IsString()
  @Length(200, 16384)
  csrPem!: string;

  @IsInt()
  @Min(1)
  @Max(825)
  validityDays = 365;
}

export class CreateTrustedDeviceEnrollmentDto {
  @IsString()
  @Length(3, 128)
  name!: string;

  @IsInt()
  @Min(1)
  @Max(825)
  validityDays = 365;
}

export class CreateTrustedDeviceEnrollmentRequestDto {
  @IsString()
  @Length(3, 128)
  name!: string;

  @IsIn(['WINDOWS'])
  platform!: 'WINDOWS';

  @IsInt()
  @Min(1)
  @Max(825)
  validityDays = 365;

  @IsString()
  @Length(10, 1000)
  justification!: string;

  @IsOptional()
  @IsString()
  @MaxLength(128)
  inventoryNumber?: string;
}

export class TrustedDeviceEnrollmentDecisionDto {
  @IsOptional()
  @IsString()
  @MaxLength(1000)
  comment?: string;
}

export class TrustedDeviceDeletionDecisionDto {
  @IsOptional()
  @IsString()
  @MaxLength(1000)
  comment?: string;
}
