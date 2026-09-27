import {
  IsBase64,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  IsUUID,
  Length,
  Matches,
  Max,
  MaxLength,
  Min,
} from 'class-validator';

export class CreateTokenEnrollmentDto {
  @Matches(/^[a-z][a-z0-9._-]{2,63}$/)
  username!: string;

  @IsOptional()
  @IsIn(['NEW', 'REENROLL', 'REPLACE'])
  operation?: 'NEW' | 'REENROLL' | 'REPLACE';

  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(825)
  validityDays?: number;
}

export class TokenEnrollmentDecisionDto {
  @IsOptional()
  @IsString()
  @MaxLength(1000)
  comment?: string;
}

export class AuthorizeEnrollmentStationDto {
  @IsUUID()
  stationId!: string;
}

export class RegisterEnrollmentStationDto {
  @IsString()
  @Length(3, 128)
  name!: string;

  @Matches(/^[A-Fa-f0-9: ]{8,256}$/)
  certificateSerial!: string;

  @Matches(/^[a-z][a-z0-9._-]{2,63}$/)
  administratorUsername!: string;
}

export class SubmitTokenCsrDto {
  @IsString()
  @Length(3, 128)
  manufacturer!: string;

  @IsString()
  @Length(1, 128)
  model!: string;

  @IsOptional()
  @Matches(/^[A-Za-z0-9._:-]{3,128}$/)
  deviceSerial?: string;

  @IsString()
  @Length(3, 256)
  providerName!: string;

  @IsString()
  @Length(1, 512)
  containerId!: string;

  @IsIn(['REMOVABLE_KEY_CONTAINER', 'HARDWARE_CRYPTOGRAPHIC_KEY', 'UNKNOWN'])
  assuranceLevel!:
    'REMOVABLE_KEY_CONTAINER' | 'HARDWARE_CRYPTOGRAPHIC_KEY' | 'UNKNOWN';

  @IsString()
  @Length(200, 16384)
  csrPem!: string;
}

export class CompleteTokenProofDto {
  @IsBase64()
  @Length(16, 4096)
  challenge!: string;

  @IsBase64()
  @Length(16, 8192)
  signature!: string;
}
