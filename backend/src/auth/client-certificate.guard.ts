import {
  CanActivate,
  ExecutionContext,
  Injectable,
  Optional,
  UnauthorizedException,
} from '@nestjs/common';
import { TLSSocket } from 'node:tls';

import { CertificateRevocationService } from './certificate-revocation.service';
import { AuthenticatedRequest } from './client-identity.decorator';
import { normalizeCertificateSerialNumber } from './certificate-revocation.service';
import { HardwareTokenValidationService } from './hardware-token-validation.service';

interface HardwareCertificateEnvironment {
  ADMIN_HARDWARE_CERTIFICATE_REQUIRED?: string;
  ADMIN_HARDWARE_USERNAME?: string;
  ADMIN_HARDWARE_CERTIFICATE_SERIALS?: string;
}

interface ClientCertificateIdentityFields {
  subject?: { CN?: string | string[] };
  subjectaltname?: string;
}

export function extractClientCertificateIdentity(
  certificate: ClientCertificateIdentityFields,
): string | undefined {
  const uriIdentity = certificate.subjectaltname
    ?.split(',')
    .map((part) => part.trim())
    .find((part) => part.startsWith('URI:urn:pam:user:'))
    ?.slice('URI:urn:pam:user:'.length)
    .trim();
  if (uriIdentity) return uriIdentity;

  const commonName = certificate.subject?.CN;
  return (Array.isArray(commonName) ? commonName[0] : commonName)?.trim();
}

export function isHardwareAdminCertificateAllowed(
  identity: string,
  serialNumber: string,
  environment: HardwareCertificateEnvironment = process.env,
): boolean {
  const required =
    environment.ADMIN_HARDWARE_CERTIFICATE_REQUIRED?.trim().toLowerCase() ===
    'true';

  if (!required) {
    return true;
  }

  const protectedUsername =
    environment.ADMIN_HARDWARE_USERNAME?.trim() || 'admin1';

  if (identity !== protectedUsername) {
    return true;
  }

  const allowedSerialNumbers = new Set(
    (environment.ADMIN_HARDWARE_CERTIFICATE_SERIALS ?? '')
      .split(',')
      .map((item) => normalizeCertificateSerialNumber(item))
      .filter(Boolean),
  );

  return allowedSerialNumbers.has(
    normalizeCertificateSerialNumber(serialNumber),
  );
}

@Injectable()
export class ClientCertificateGuard implements CanActivate {
  constructor(
    private readonly certificateRevocationService: CertificateRevocationService,
    @Optional()
    private readonly hardwareTokens?: HardwareTokenValidationService,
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
    const identity = extractClientCertificateIdentity(certificate);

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

    const registeredHardwareToken = this.hardwareTokens
      ? await this.hardwareTokens.validateAndActivateFirstUse(
          identity,
          serialNumber,
          request.ip,
        )
      : false;

    if (
      !registeredHardwareToken &&
      !isHardwareAdminCertificateAllowed(identity, serialNumber)
    ) {
      throw new UnauthorizedException(
        'Для системного администратора требуется разрешённый аппаратный сертификат Рутокен',
      );
    }

    request.clientIdentity = identity;
    request.clientCertificateSerialNumber = serialNumber;

    return true;
  }
}
