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
import {
  normalizeCertificateFingerprint,
  normalizeCertificateSerialNumber,
} from './certificate-serial';
import { extractClientCertificateIdentity } from './certificate-identity';
import { AuthenticatedRequest } from './client-identity.decorator';
import { DemoCertificateRevocationService } from './demo-certificate-revocation.service';
import { isConfiguredHardwareAdminCertificate } from './hardware-admin-certificate-policy';
import { HardwareTokenValidationService } from './hardware-token-validation.service';
import {
  readCookieValue,
  TRUSTED_DEVICE_SESSION_COOKIE,
  TrustedDeviceAccessService,
} from './trusted-device-access.service';
import { UserCertificateSelectionService } from './user-certificate-selection.service';
import { TestingCertificateRegistryService } from './testing-certificate-registry.service';

export { extractClientCertificateIdentity } from './certificate-identity';

@Injectable()
export class ClientCertificateGuard implements CanActivate {
  constructor(
    private readonly demoCertificateRevocations: DemoCertificateRevocationService,
    @Optional()
    private readonly hardwareTokens?: HardwareTokenValidationService,
    @Optional()
    private readonly auditService?: AuditService,
    @Optional()
    private readonly trustedDevices?: TrustedDeviceAccessService,
    @Optional()
    private readonly allowedCertificates?: UserCertificateSelectionService,
    @Optional()
    private readonly testingCertificates?: TestingCertificateRegistryService,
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
      request.clientCertificatePresented = false;
      return this.validateSessionRequest(request);
    }

    request.clientCertificatePresented = true;

    const certificate = socket.getPeerCertificate();
    const identity = extractClientCertificateIdentity(certificate);

    if (!identity) {
      throw new UnauthorizedException(
        'Сертификат не содержит единственный допустимый URI SAN пользователя',
      );
    }

    const serialNumber = normalizeCertificateSerialNumber(
      certificate.serialNumber ?? '',
    );
    const certificateFingerprint = normalizeCertificateFingerprint(
      certificate.fingerprint256 ?? '',
    );

    if (!serialNumber) {
      throw new UnauthorizedException(
        'Клиентский сертификат не содержит серийный номер',
      );
    }

    const registeredHardwareToken = this.hardwareTokens
      ? await this.hardwareTokens.isRegisteredCertificate(serialNumber)
      : false;
    const testingCertificate =
      !registeredHardwareToken &&
      this.testingCertificates?.isAllowed(identity, serialNumber) === true;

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
        certificateFingerprint,
        request.ip,
      );
    }

    let certificateKind: NonNullable<
      AuthenticatedRequest['clientCertificateKind']
    > = registeredHardwareToken
      ? 'REGISTERED_HARDWARE_TOKEN'
      : testingCertificate
        ? 'TESTING_EXPORTABLE'
        : 'SOFTWARE_DEMO';

    if (!registeredHardwareToken && !testingCertificate) {
      const configuredHardwareAdminCertificate =
        isConfiguredHardwareAdminCertificate(identity, serialNumber);
      if (
        !configuredHardwareAdminCertificate &&
        (await this.hardwareTokens?.hasBoundTokenForOwner(identity))
      ) {
        throw new UnauthorizedException(
          'Предъявленный сертификат пользователя не зарегистрирован как действующий аппаратный токен',
        );
      }

      if (
        !configuredHardwareAdminCertificate &&
        this.allowedCertificates &&
        !(await this.allowedCertificates.listAllowedSerials()).includes(
          serialNumber,
        )
      ) {
        throw new UnauthorizedException(
          'Предъявленный программный сертификат не является текущим сертификатом пользователя',
        );
      }

      if (configuredHardwareAdminCertificate) {
        certificateKind = 'CONFIGURED_ADMIN_TOKEN';
      }
      if (
        !configuredHardwareAdminCertificate &&
        (await this.demoCertificateRevocations.isRevoked(serialNumber))
      ) {
        throw new UnauthorizedException(
          'Программный сертификат локально отозван или приостановлен',
        );
      }
    }

    request.clientIdentity = identity;
    request.clientCertificateSerialNumber = serialNumber;
    request.clientCertificateKind = certificateKind;

    if (this.trustedDevices) {
      try {
        await this.trustedDevices.assertTrustedRequest(
          request,
          identity,
          serialNumber,
        );
      } catch (error: unknown) {
        await this.trustedDevices.recordAccessDenied(
          identity,
          request.ip,
          error instanceof Error
            ? error.message
            : 'Проверка доверенного рабочего места не выполнена',
        );
        throw error;
      }
    }

    return true;
  }

  private async validateSessionRequest(
    request: AuthenticatedRequest,
  ): Promise<boolean> {
    if (!this.trustedDevices) {
      throw new UnauthorizedException(
        'Требуется действительный клиентский сертификат',
      );
    }
    const token = readCookieValue(
      request.headers.cookie,
      process.env.TRUSTED_DEVICE_SESSION_COOKIE ??
        TRUSTED_DEVICE_SESSION_COOKIE,
    );
    if (!token) {
      throw new UnauthorizedException(
        'Требуется действительная сессия доверенного рабочего места',
      );
    }
    const session = await this.trustedDevices.authenticateSession(
      token,
      request.ip,
    );
    const normalizedSerial = normalizeCertificateSerialNumber(
      session.userCertificateSerial,
    );
    if (
      this.allowedCertificates &&
      !(await this.allowedCertificates.listAllowedSerials()).includes(
        normalizedSerial,
      )
    ) {
      throw new UnauthorizedException(
        'Сертификат текущей сессии приостановлен, отозван или больше не привязан к пользователю',
      );
    }
    request.clientIdentity = session.username;
    request.clientCertificateSerialNumber = normalizedSerial;
    request.trustedDeviceId = session.deviceId;
    request.trustedDeviceName = session.deviceName;
    request.authenticationSessionId = session.sessionId;
    request.clientCertificateKind =
      (await this.hardwareTokens?.isRegisteredCertificate(
        session.userCertificateSerial,
      ))
        ? 'REGISTERED_HARDWARE_TOKEN'
        : isConfiguredHardwareAdminCertificate(
              session.username,
              session.userCertificateSerial,
            )
          ? 'CONFIGURED_ADMIN_TOKEN'
          : 'SOFTWARE_DEMO';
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
