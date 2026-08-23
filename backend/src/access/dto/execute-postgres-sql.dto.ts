import { IsString, MaxLength, MinLength } from 'class-validator';

export class ExecutePostgresSqlDto {
  @IsString()
  @MinLength(1)
  @MaxLength(100_000)
  sql!: string;
}
