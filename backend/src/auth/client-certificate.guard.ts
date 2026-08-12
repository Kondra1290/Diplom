import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { TLSSocket } from 'node:tls';

import { CertificateRevocationService } from './certificate-revocation.service';
import { AuthenticatedRequest } from './client-identity.decorator';
import { normalizeCertificateSerialNumber } from './certificate-revocation.service';

@Injectable()
export class ClientCertificateGuard implements CanActivate {
  constructor(
    private readonly certificateRevocationService: CertificateRevocationService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const socket = request.socket;

    if (!(socket instanceof TLSSocket) || !socket.authorized) {
      throw new UnauthorizedException(
        'Требуется действительный клиентский сертификат',
      );
    }

    const certificate = socket.getPeerCertificate();
    const commonName = certificate.subject?.CN;
    const identity = (
      Array.isArray(commonName) ? commonName[0] : commonName
    )?.trim();

    if (!identity) {
      throw new UnauthorizedException(
        'Сертификат не содержит идентификатор пользователя',
      );
    }

    const serialNumber = normalizeCertificateSerialNumber(
      certificate.serialNumber ?? '',
    );

    if (
      !serialNumber ||
      (await this.certificateRevocationService.isRevoked(serialNumber))
    ) {
      throw new UnauthorizedException(
        'Клиентский сертификат отозван, приостановлен или не содержит серийный номер',
      );
    }

    request.clientIdentity = identity;
    request.clientCertificateSerialNumber = serialNumber;

    return true;
  }
}
