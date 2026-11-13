import { createParamDecorator, ExecutionContext } from '@nestjs/common';
import { Request } from 'express';

export interface AuthenticatedRequest extends Request {
  clientIdentity?: string;
  clientCertificateSerialNumber?: string;
  clientCertificatePresented?: boolean;
  authenticationSessionId?: string;
  clientCertificateKind?:
    | 'SOFTWARE_DEMO'
    | 'TESTING_EXPORTABLE'
    | 'REGISTERED_HARDWARE_TOKEN'
    | 'CONFIGURED_ADMIN_TOKEN';
  trustedDeviceId?: string;
  trustedDeviceName?: string;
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

export const AuthenticationSessionId = createParamDecorator(
  (_data: unknown, context: ExecutionContext): string | undefined => {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();

    return request.authenticationSessionId;
  },
);
