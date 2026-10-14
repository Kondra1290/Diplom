import {
  CanActivate,
  ExecutionContext,
  Injectable,
  Optional,
  UnauthorizedException,
} from '@nestjs/common';
import { randomUUID } from 'node:crypto';
import { TLSSocket } from 'node:tls';

import { AuditService } from '../audit/audit.service';
import { normalizeCertificateSerialNumber } from './certificate-serial';
import { AuthenticatedRequest } from './client-identity.decorator';
import { DemoCertificateRevocationService } from './demo-certificate-revocation.service';
import {
  isConfiguredHardwareAdminCertificate,
  isHardwareAdminCertificateAllowed,
  isTestAdminDemoCertificateAllowed,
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
    @Optional()
    private readonly auditService?: AuditService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<AuthenticatedRequest>();

    try {
      return await this.validateRequest(request);
    } catch (error: unknown) {
      await this.recordFailedLogin(request, error);
      throw error;
    }
  }

  private async validateRequest(
    request: AuthenticatedRequest,
  ): Promise<boolean> {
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

    const quarantinedHardwareCertificate =
      !registeredHardwareToken &&
      this.hardwareTokens &&
      typeof this.hardwareTokens.isQuarantinedCertificate === 'function'
        ? await this.hardwareTokens.isQuarantinedCertificate(serialNumber)
        : false;
    if (quarantinedHardwareCertificate) {
      throw new UnauthorizedException(
        'Сертификат аппаратного токена ещё не прошёл подтверждение владения закрытым ключом',
      );
    }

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
      const allowedTestAdministratorCertificate =
        isTestAdminDemoCertificateAllowed(identity, serialNumber);
      if (
        !allowedTestAdministratorCertificate &&
        (await this.hardwareTokens?.hasBoundTokenForOwner(identity))
      ) {
        throw new UnauthorizedException(
          'Браузер предъявил старый программный сертификат пользователя. Перезапустите браузер и выберите аппаратный сертификат этого пользователя, выпущенный Password Manager Vault Intermediate CA',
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

  private async recordFailedLogin(
    request: AuthenticatedRequest,
    error: unknown,
  ): Promise<void> {
    if (request.path !== '/ldap/me' || !this.auditService) return;

    const socket = request.socket;
    const certificate =
      socket instanceof TLSSocket && socket.authorized
        ? socket.getPeerCertificate()
        : undefined;
    const identity = certificate
      ? extractClientCertificateIdentity(certificate)
      : undefined;

    await this.auditService
      .record({
        correlationId: randomUUID(),
        eventTypeCode: 'USER_LOGIN_FAILED',
        resultCode: 'DENY',
        severityCode: 'WARN',
        actionCode: 'authenticate_user',
        objectTypeCode: 'CLIENT_CERTIFICATE',
        actorUsername: identity ?? 'unknown',
        objectName: identity,
        ipAddress: request.ip,
        message:
          error instanceof Error
            ? error.message.slice(0, 500)
            : 'Аутентификация по клиентскому сертификату не выполнена',
      })
      .catch(() => undefined);
  }
}
