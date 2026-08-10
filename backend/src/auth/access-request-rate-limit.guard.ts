import {
  CanActivate,
  ExecutionContext,
  HttpException,
  HttpStatus,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

import { AuthenticatedRequest } from './client-identity.decorator';

interface RateLimitWindow {
  count: number;
  startedAt: number;
}

@Injectable()
export class AccessRequestRateLimitGuard implements CanActivate {
  private readonly windows = new Map<string, RateLimitWindow>();
  private readonly maximumRequests: number;
  private readonly windowMilliseconds: number;

  constructor(configService: ConfigService) {
    this.maximumRequests = this.readPositiveInteger(
      configService.get<string>('ACCESS_REQUEST_RATE_LIMIT'),
      20,
    );
    this.windowMilliseconds = this.readPositiveInteger(
      configService.get<string>('ACCESS_REQUEST_RATE_WINDOW_MS'),
      60_000,
    );
  }

  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const serialNumber = request.clientCertificateSerialNumber;

    if (!serialNumber) {
      throw new UnauthorizedException('Client certificate is required');
    }

    const now = Date.now();
    const current = this.windows.get(serialNumber);

    if (!current || now - current.startedAt >= this.windowMilliseconds) {
      this.windows.set(serialNumber, { count: 1, startedAt: now });
      this.removeExpiredWindows(now);
      return true;
    }

    current.count += 1;

    if (current.count > this.maximumRequests) {
      throw new HttpException(
        'Too many access requests for this certificate',
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    return true;
  }

  private removeExpiredWindows(now: number): void {
    if (this.windows.size < 1000) {
      return;
    }

    for (const [key, window] of this.windows) {
      if (now - window.startedAt >= this.windowMilliseconds) {
        this.windows.delete(key);
      }
    }
  }

  private readPositiveInteger(value: string | undefined, fallback: number) {
    const parsed = Number(value);

    return Number.isInteger(parsed) && parsed > 0 ? parsed : fallback;
  }
}
