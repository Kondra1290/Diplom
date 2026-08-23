import { existsSync, readFileSync } from 'node:fs';
import { Agent } from 'node:https';
import { isAbsolute, resolve } from 'node:path';

import { HttpService } from '@nestjs/axios';
import {
  Injectable,
  Logger,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { firstValueFrom } from 'rxjs';

export interface OpaAccessInput {
  user: {
    username: string;
    role: string;
    groups: string[];
  };
  resource: string;
  action: string;
  request: {
    ip_address: string;
    requested_at: string;
  };
  policy: {
    allowed_cidrs: string[];
    timezone: string;
    start_hour: number;
    end_hour: number;
    allowed_weekdays: string[];
  };
  user_policy?: {
    allowed_cidrs: string[];
    timezone: string;
    start_hour: number;
    end_hour: number;
    allowed_weekdays: string[];
  };
}

export interface ResourceAccessPolicySource {
  accessAllowedCidrs: string[];
  accessTimezone: string;
  accessStartHour: number;
  accessEndHour: number;
  accessAllowedWeekdays: string[];
}

export function createOpaResourcePolicy(resource: ResourceAccessPolicySource) {
  return {
    allowed_cidrs: resource.accessAllowedCidrs,
    timezone: resource.accessTimezone,
    start_hour: resource.accessStartHour,
    end_hour: resource.accessEndHour,
    allowed_weekdays: resource.accessAllowedWeekdays,
  };
}

export interface UserAccessPolicySource {
  allowedCidrs: string[];
  timezone: string;
  startHour: number;
  endHour: number;
  allowedWeekdays: string[];
}

export function createOpaUserPolicy(policy: UserAccessPolicySource) {
  return {
    allowed_cidrs: policy.allowedCidrs,
    timezone: policy.timezone,
    start_hour: policy.startHour,
    end_hour: policy.endHour,
    allowed_weekdays: policy.allowedWeekdays,
  };
}

interface OpaDecisionResponse {
  result?: boolean;
}

@Injectable()
export class OpaService {
  private readonly logger = new Logger(OpaService.name);
  private readonly opaUrl: string;
  private readonly httpsAgent?: Agent;

  constructor(
    private readonly httpService: HttpService,
    private readonly configService: ConfigService,
  ) {
    this.opaUrl = this.configService
      .getOrThrow<string>('OPA_URL')
      .replace(/\/+$/, '');

    if (this.opaUrl.startsWith('https://')) {
      this.httpsAgent = new Agent({
        ca: this.readConfiguredFile('OPA_CA_PATH'),
        cert: this.readConfiguredFile('OPA_CLIENT_CERT_PATH'),
        key: this.readConfiguredFile('OPA_CLIENT_KEY_PATH'),
        rejectUnauthorized: true,
        minVersion: 'TLSv1.2',
      });
    } else if (this.configService.get<string>('NODE_ENV') === 'production') {
      throw new Error('OPA_URL must use https:// in production');
    }
  }

  async isAllowed(input: OpaAccessInput): Promise<boolean> {
    const url = `${this.opaUrl}/v1/data/access/allow`;

    try {
      const response = await firstValueFrom(
        this.httpService.post<OpaDecisionResponse>(
          url,
          { input },
          { httpsAgent: this.httpsAgent },
        ),
      );

      const result = response.data.result;

      if (typeof result !== 'boolean') {
        throw new Error('OPA returned a response without boolean result');
      }

      return result;
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);

      this.logger.error(`OPA request failed: ${message}`);

      throw new ServiceUnavailableException(
        'Не удалось получить решение от OPA',
      );
    }
  }

  private readConfiguredFile(settingName: string): Buffer {
    const configuredPath = this.configService.getOrThrow<string>(settingName);
    const resolvedPath = isAbsolute(configuredPath)
      ? configuredPath
      : resolve(process.cwd(), configuredPath);

    if (!existsSync(resolvedPath)) {
      throw new Error(`${settingName} file was not found: ${resolvedPath}`);
    }

    return readFileSync(resolvedPath);
  }
}
