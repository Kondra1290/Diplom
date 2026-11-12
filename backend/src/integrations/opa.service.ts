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
    requested_at: string;
  };
  policy: {
    timezone: string;
    start_hour: number;
    end_hour: number;
    allowed_weekdays: string[];
  };
  user_policy?: {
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
    timezone: policy.timezone,
    start_hour: policy.startHour,
    end_hour: policy.endHour,
    allowed_weekdays: policy.allowedWeekdays,
  };
}

interface OpaDecisionResponse {
  result?: boolean;
}

interface OpaBatchDecisionResponse {
  result?: boolean[];
}

interface OpaBatchDecisionResponse {
  result?: boolean[];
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

  async checkHealth(): Promise<void> {
    await firstValueFrom(
      this.httpService.get(`${this.opaUrl}/health`, {
        httpsAgent: this.httpsAgent,
        timeout: 3_000,
        validateStatus: (status) => status === 200,
      }),
    );
  }

  async isAllowedBatch(inputs: OpaAccessInput[]): Promise<boolean[]> {
    if (inputs.length === 0) return [];
    const url = `${this.opaUrl}/v1/data/access/batch_allow`;

    try {
      const response = await firstValueFrom(
        this.httpService.post<OpaBatchDecisionResponse>(
          url,
          { input: { requests: inputs } },
          { httpsAgent: this.httpsAgent },
        ),
      );
      const result = response.data.result;
      if (
        !Array.isArray(result) ||
        result.length !== inputs.length ||
        result.some((decision) => typeof decision !== 'boolean')
      ) {
        throw new Error('OPA returned an invalid batch response');
      }
      return result;
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : String(error);
      this.logger.error(`OPA batch request failed: ${message}`);
      throw new ServiceUnavailableException(
        'Не удалось получить решения от OPA',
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
