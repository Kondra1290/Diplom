import {
  IsBase64,
  IsInt,
  IsOptional,
  IsString,
  Length,
  Matches,
  Max,
  MaxLength,
  Min,
} from 'class-validator';

export class CreateEnrollmentStationRequestDto {
  @Matches(/^pam-enrollment-station-[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/)
  name!: string;

  @Matches(/^[A-Za-z0-9][A-Za-z0-9.-]{0,253}[A-Za-z0-9]$/)
  hostName!: string;

  @Matches(/^[a-z][a-z0-9._-]{2,63}$/)
  administratorUsername!: string;

  @IsOptional()
  @IsString()
  @MaxLength(500)
  description?: string;

  @IsOptional()
  @IsInt()
  @Min(30)
  @Max(825)
  validityDays?: number;
}

export class EnrollmentStationDecisionDto {
  @IsOptional()
  @IsString()
  @MaxLength(1000)
  comment?: string;
}

export class SubmitEnrollmentStationCsrDto {
  @IsString()
  @Length(200, 16384)
  csrPem!: string;
}

export class CompleteEnrollmentStationProofDto {
  @IsBase64()
  @Length(16, 4096)
  challenge!: string;

  @IsBase64()
  @Length(16, 8192)
  signature!: string;
}
