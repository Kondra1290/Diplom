import { createParamDecorator, ExecutionContext } from '@nestjs/common';
import { Request } from 'express';

export interface AuthenticatedRequest extends Request {
  clientIdentity?: string;
  clientCertificateSerialNumber?: string;
}

export const ClientIdentity = createParamDecorator(
  (_data: unknown, context: ExecutionContext): string => {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();

    return request.clientIdentity ?? '';
  },
);

export const ClientCertificateSerialNumber = createParamDecorator(
  (_data: unknown, context: ExecutionContext): string => {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();

    return request.clientCertificateSerialNumber ?? '';
  },
);
