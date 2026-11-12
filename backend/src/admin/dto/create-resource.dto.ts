import {
  ArrayMaxSize,
  ArrayMinSize,
  IsArray,
  IsBoolean,
  IsIn,
  IsInt,
  IsOptional,
  IsObject,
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
  @Matches(
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
  )
  credentialReferenceId!: string;

  @IsOptional()
  @IsIn(['open_session'])
  allowedAction?: 'open_session';

  @IsIn([
    'http_basic',
    'demo_cookie_proxy',
    'grafana_basic_proxy',
    'form_cookie_proxy',
    'postgres_broker',
    'ssh_broker',
    'mail_broker',
  ])
  connectorType!:
    | 'http_basic'
    | 'demo_cookie_proxy'
    | 'grafana_basic_proxy'
    | 'form_cookie_proxy'
    | 'postgres_broker'
    | 'ssh_broker'
    | 'mail_broker';

  @IsOptional()
  @IsString()
  @MaxLength(64)
  @Matches(/^[a-z0-9][a-z0-9.-]*$/)
  connectorProfileCode?: string;

  @IsOptional()
  @IsObject()
  connectorConfig?: Record<string, unknown>;

  @IsString()
  @MaxLength(2000)
  @Matches(/^(https|postgresql|ssh):\/\/[^\s]+$/)
  targetUrl!: string;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(86400)
  sessionTtlSeconds?: number;

  @IsOptional()
  @IsBoolean()
  approvalRequired?: boolean;

  @IsOptional()
  @IsBoolean()
  criticalResource?: boolean;

  @IsOptional()
  @IsInt()
  @Min(60)
  @Max(86400)
  approvalTtlSeconds?: number;

  @IsOptional()
  @IsBoolean()
  active?: boolean;

  @IsOptional()
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(32)
  @IsString({ each: true })
  @MaxLength(64, { each: true })
  accessAllowedCidrs?: string[];

  @IsOptional()
  @IsString()
  @MaxLength(128)
  accessTimezone?: string;

  @IsOptional()
  @IsInt()
  @Min(0)
  @Max(23)
  accessStartHour?: number;

  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(24)
  accessEndHour?: number;

  @IsOptional()
  @IsArray()
  @ArrayMinSize(1)
  @ArrayMaxSize(7)
  @IsIn(
    [
      'Monday',
      'Tuesday',
      'Wednesday',
      'Thursday',
      'Friday',
      'Saturday',
      'Sunday',
    ],
    { each: true },
  )
  accessAllowedWeekdays?: string[];
}
