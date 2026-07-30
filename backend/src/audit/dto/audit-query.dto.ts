import { Transform } from 'class-transformer';
import { IsInt, Max, Min } from 'class-validator';

export class AuditQueryDto {
  @Transform(({ value }) => (value === undefined ? 50 : Number(value)))
  @IsInt()
  @Min(1)
  @Max(200)
  limit = 50;
}
