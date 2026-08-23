import { IsString, Matches, MaxLength } from 'class-validator';

export class AnalyzeResourceTargetDto {
  @IsString()
  @MaxLength(2000)
  @Matches(/^(https|postgresql):\/\/[^\s]+$/)
  targetUrl!: string;
}
