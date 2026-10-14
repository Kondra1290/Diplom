import { IsInt, IsUUID, Matches, Max, Min } from 'class-validator';

export class CreateSoftwareCertificateEnrollmentDto {
  @Matches(/^[a-z][a-z0-9._-]{2,63}$/)
  username!: string;

  @IsUUID()
  trustedDeviceId!: string;

  @IsInt()
  @Min(30)
  @Max(825)
  validityDays = 365;
}
