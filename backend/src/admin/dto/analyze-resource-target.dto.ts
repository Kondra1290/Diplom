import {
  IsIn,
  IsOptional,
  IsString,
  Matches,
  MaxLength,
} from 'class-validator';

export class AnalyzeResourceTargetDto {
  @IsOptional()
  @IsIn([
    'http_basic',
    'demo_cookie_proxy',
    'grafana_basic_proxy',
    'form_cookie_proxy',
    'postgres_broker',
    'ssh_broker',
    'mail_broker',
  ])
  connectorType?:
    | 'http_basic'
    | 'demo_cookie_proxy'
    | 'grafana_basic_proxy'
    | 'form_cookie_proxy'
    | 'postgres_broker'
    | 'ssh_broker'
    | 'mail_broker';

  @IsString()
  @MaxLength(2000)
  @Matches(/^(https|postgresql|ssh):\/\/[^\s]+$/)
  targetUrl!: string;
}
