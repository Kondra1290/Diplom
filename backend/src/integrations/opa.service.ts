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
}

interface OpaDecisionResponse {
  result?: boolean;
}

@Injectable()
export class OpaService {
  private readonly logger = new Logger(OpaService.name);
  private readonly opaUrl: string;

  constructor(
    private readonly httpService: HttpService,
    private readonly configService: ConfigService,
  ) {
    this.opaUrl = this.configService
      .getOrThrow<string>('OPA_URL')
      .replace(/\/+$/, '');
  }

  async isAllowed(input: OpaAccessInput): Promise<boolean> {
    const url = `${this.opaUrl}/v1/data/access/allow`;

    try {
      const response = await firstValueFrom(
        this.httpService.post<OpaDecisionResponse>(url, {
          input,
        }),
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
}
