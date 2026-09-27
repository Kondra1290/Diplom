import {
  CanActivate,
  ExecutionContext,
  Injectable,
  Optional,
  UnauthorizedException,
} from '@nestjs/common';
import { TLSSocket } from 'node:tls';

import { normalizeCertificateSerialNumber } from './certificate-serial';
import { AuthenticatedRequest } from './client-identity.decorator';
import { DemoCertificateRevocationService } from './demo-certificate-revocation.service';
import {
  isConfiguredHardwareAdminCertificate,
  isHardwareAdminCertificateAllowed,
} from './hardware-admin-certificate-policy';
import { HardwareTokenValidationService } from './hardware-token-validation.service';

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

@Injectable()
export class ClientCertificateGuard implements CanActivate {
  constructor(
    private readonly demoCertificateRevocations: DemoCertificateRevocationService,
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

    if (!serialNumber) {
      throw new UnauthorizedException(
        'Клиентский сертификат не содержит серийный номер',
      );
    }

    const registeredHardwareToken = this.hardwareTokens
      ? await this.hardwareTokens.isRegisteredCertificate(serialNumber)
      : false;

    if (registeredHardwareToken) {
      await this.hardwareTokens!.validateAndActivateFirstUse(
        identity,
        serialNumber,
        request.ip,
      );
    }

    let certificateKind: NonNullable<
      AuthenticatedRequest['clientCertificateKind']
    > = registeredHardwareToken ? 'REGISTERED_HARDWARE_TOKEN' : 'SOFTWARE_DEMO';

    if (!registeredHardwareToken) {
      if (await this.hardwareTokens?.hasBoundTokenForOwner(identity)) {
        throw new UnauthorizedException(
          'Для пользователя зарегистрирован аппаратный токен; демонстрационный программный сертификат использовать нельзя',
        );
      }

      if (!isHardwareAdminCertificateAllowed(identity, serialNumber)) {
        throw new UnauthorizedException(
          'Для системного администратора требуется разрешённый аппаратный сертификат Рутокен',
        );
      }

      const configuredHardwareAdminCertificate =
        isConfiguredHardwareAdminCertificate(identity, serialNumber);
      if (configuredHardwareAdminCertificate) {
        certificateKind = 'CONFIGURED_ADMIN_TOKEN';
      }
      if (
        !configuredHardwareAdminCertificate &&
        (await this.demoCertificateRevocations.isRevoked(serialNumber))
      ) {
        throw new UnauthorizedException(
          'Демонстрационный программный сертификат локально отозван или приостановлен',
        );
      }
    }

    request.clientIdentity = identity;
    request.clientCertificateSerialNumber = serialNumber;
    request.clientCertificateKind = certificateKind;

    return true;
  }
}
