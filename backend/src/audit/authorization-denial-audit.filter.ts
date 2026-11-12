import { randomUUID } from 'node:crypto';

import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  ForbiddenException,
  Injectable,
  Logger,
} from '@nestjs/common';
import type { Response } from 'express';

import type { AuthenticatedRequest } from '../auth/client-identity.decorator';
import { AuditService } from './audit.service';

@Catch(ForbiddenException)
@Injectable()
export class AuthorizationDenialAuditFilter implements ExceptionFilter {
  private readonly logger = new Logger(AuthorizationDenialAuditFilter.name);

  constructor(private readonly auditService: AuditService) {}

  async catch(
    exception: ForbiddenException,
    host: ArgumentsHost,
  ): Promise<void> {
    const context = host.switchToHttp();
    const request = context.getRequest<AuthenticatedRequest>();
    const response = context.getResponse<Response>();
    const status = exception.getStatus();

    if (request.clientIdentity) {
      try {
        await this.auditService.record({
          correlationId: randomUUID(),
          eventTypeCode: 'AUTHORIZATION_DENIED',
          resultCode: 'DENY',
          severityCode: 'WARN',
          actionCode: 'check_access',
          actorUsername: request.clientIdentity,
          objectName: `${request.method} ${request.path}`.slice(0, 255),
          ipAddress: request.ip,
          message: 'Запрос отклонён проверкой полномочий',
        });
      } catch {
        this.logger.error('Could not record an authorization denial');
      }
    }

    const body = exception.getResponse();
    response.status(status).json(
      typeof body === 'string'
        ? {
            message: body,
            error: 'Forbidden',
            statusCode: status,
          }
        : body,
    );
  }
}
