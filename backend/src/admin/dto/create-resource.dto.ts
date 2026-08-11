import {
  IsBoolean,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
  Max,
  Min,
  MinLength,
} from 'class-validator';

export class CreateResourceDto {
  @IsString()
  @MinLength(2)
  @MaxLength(128)
  @Matches(/^[a-z0-9][a-z0-9._-]*$/)
  code!: string;

  @IsString()
  @MinLength(2)
  @MaxLength(255)
  name!: string;

  @IsOptional()
  @IsString()
  @MaxLength(2000)
  description?: string;

  @IsString()
  @MinLength(1)
  @MaxLength(128)
  @Matches(/^[A-Za-z0-9_-]+$/)
  vaultMount!: string;

  @IsString()
  @MinLength(1)
  @MaxLength(512)
  @Matches(/^(?!\/)(?!.*\/\/)[A-Za-z0-9._/-]+$/)
  vaultPath!: string;

  @IsOptional()
  @IsIn(['open_session'])
  allowedAction?: 'open_session';

  @IsOptional()
  @IsIn([
    'http_basic',
    'demo_cookie_proxy',
    'grafana_basic_proxy',
    'postgres_broker',
  ])
  connectorType?:
    | 'http_basic'
    | 'demo_cookie_proxy'
    | 'grafana_basic_proxy'
    | 'postgres_broker';

  @IsString()
  @MaxLength(2000)
  @Matches(/^(https|postgresql):\/\/[^\s]+$/)
  targetUrl!: string;

  @IsOptional()
  @IsInt()
  @Min(60)
  @Max(3600)
  sessionTtlSeconds?: number;

  @IsOptional()
  @IsBoolean()
  active?: boolean;
}
