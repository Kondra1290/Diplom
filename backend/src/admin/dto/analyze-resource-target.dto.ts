import { IsIn, IsString, Matches, MaxLength } from 'class-validator';

export class AnalyzeResourceTargetDto {
  @IsIn([
    'http_basic',
    'demo_cookie_proxy',
    'grafana_basic_proxy',
    'postgres_broker',
  ])
  connectorType!:
    | 'http_basic'
    | 'demo_cookie_proxy'
    | 'grafana_basic_proxy'
    | 'postgres_broker';

  @IsString()
  @MaxLength(2000)
  @Matches(/^(https|postgresql):\/\/[^\s]+$/)
  targetUrl!: string;
}
