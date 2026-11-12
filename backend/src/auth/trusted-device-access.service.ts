import { createHash, randomBytes, randomUUID } from 'node:crypto';

import { Injectable, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { InjectRepository } from '@nestjs/typeorm';
import type { Request } from 'express';
import { DataSource, Repository } from 'typeorm';

import { TrustedDevice } from '../admin/trusted-device.entity';
import { AuditService } from '../audit/audit.service';
import { normalizeCertificateSerialNumber } from './certificate-serial';
import { TrustedDeviceAuthGrant } from './trusted-device-grant.entity';
import { TrustedDeviceSession } from './trusted-device-session.entity';

export const TRUSTED_DEVICE_SESSION_COOKIE = 'pam_device_session';
export const TRUSTED_DEVICE_GRANT_COOKIE = 'pam_device_grant';

export function readCookieValue(
  header: string | undefined,
  name: string,
): string | undefined {
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0 || part.slice(0, separator).trim() !== name) continue;
    try {
      return decodeURIComponent(part.slice(separator + 1).trim());
    } catch {
      return undefined;
    }
  }
  return undefined;
}

export interface TrustedDeviceGrantResult {
  grant: string;
  expiresAt: Date;
  deviceId: string;
}

export interface TrustedDeviceSessionResult {
  token: string;
  expiresAt: Date;
  deviceId: string;
  deviceName: string;
}

export interface AuthenticatedTrustedDeviceSession extends TrustedDeviceSessionResult {
  username: string;
  userCertificateSerial: string;
}

interface TrustedRequest extends Request {
  trustedDeviceId?: string;
  trustedDeviceName?: string;
}

@Injectable()
export class TrustedDeviceAccessService {
  constructor(
    @InjectRepository(TrustedDevice)
    private readonly devices: Repository<TrustedDevice>,
    @InjectRepository(TrustedDeviceAuthGrant)
    private readonly grants: Repository<TrustedDeviceAuthGrant>,
    @InjectRepository(TrustedDeviceSession)
    private readonly sessions: Repository<TrustedDeviceSession>,
    private readonly dataSource: DataSource,
    private readonly config: ConfigService,
    private readonly audit: AuditService,
  ) {}

  isRequired(): boolean {
    return (
      this.config.get<string>('TRUSTED_DEVICE_AUTH_REQUIRED', 'false') ===
      'true'
    );
  }

  isSessionExemptPath(path: string): boolean {
    return path === '/ldap/device-login';
  }

  async issueGrant(
    deviceId: string,
    certificateSerial: string,
    certificateFingerprint: string,
    ipAddress?: string,
  ): Promise<TrustedDeviceGrantResult> {
    const normalizedSerial =
      normalizeCertificateSerialNumber(certificateSerial);
    const device = await this.devices.findOneBy({ id: deviceId });
    if (
      !device ||
      device.status !== 'ACTIVE' ||
      device.certificateNotAfter.getTime() <= Date.now() ||
      normalizeCertificateSerialNumber(device.certificateSerial) !==
        normalizedSerial ||
      device.certificateFingerprint !== certificateFingerprint
    ) {
      await this.recordDeviceFailure(
        deviceId,
        ipAddress,
        'Сертификат устройства не соответствует активному доверенному рабочему месту',
      );
      throw new UnauthorizedException(
        'Устройство не зарегистрировано, заблокировано или использует другой сертификат',
      );
    }

    const grant = randomBytes(32).toString('base64url');
    const ttlSeconds = this.numberSetting(
      'TRUSTED_DEVICE_GRANT_TTL_SECONDS',
      60,
      30,
      300,
    );
    const expiresAt = new Date(Date.now() + ttlSeconds * 1000);
    await this.grants.save({
      device,
      tokenHash: this.hash(grant),
      deviceCertificateSerial: normalizedSerial,
      sourceIp: this.normalizeIp(ipAddress),
      expiresAt,
      consumedAt: null,
      consumedByUsername: null,
      consumedByCertificateSerial: null,
    });

    await this.audit.record({
      correlationId: randomUUID(),
      eventTypeCode: 'TRUSTED_DEVICE_GRANT_ISSUED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'authenticate_device',
      objectTypeCode: 'TRUSTED_DEVICE',
      actorUsername: `device:${device.id}`,
      objectName: device.name,
      ipAddress,
      message: 'Отдельный mTLS-контур устройства выдал одноразовый grant',
    });

    return { grant, expiresAt, deviceId: device.id };
  }

  async consumeGrant(
    rawGrant: string,
    username: string,
    userCertificateSerial: string,
    ipAddress?: string,
  ): Promise<TrustedDeviceSessionResult> {
    if (!/^[A-Za-z0-9_-]{43}$/.test(rawGrant)) {
      await this.recordAuthenticationFailure(
        username,
        ipAddress,
        'Некорректный одноразовый grant устройства',
      );
      throw new UnauthorizedException(
        'Некорректный одноразовый grant устройства',
      );
    }
    const normalizedUserSerial = normalizeCertificateSerialNumber(
      userCertificateSerial,
    );
    const sessionToken = randomBytes(32).toString('base64url');
    const ttlMinutes = this.numberSetting(
      'TRUSTED_DEVICE_SESSION_TTL_MINUTES',
      480,
      1,
      480,
    );
    const sessionExpiresAt = new Date(Date.now() + ttlMinutes * 60_000);

    let result: {
      grant: TrustedDeviceAuthGrant;
      session: TrustedDeviceSession;
    };
    try {
      result = await this.dataSource.transaction(async (manager) => {
        const grantRepository = manager.getRepository(TrustedDeviceAuthGrant);
        const sessionRepository = manager.getRepository(TrustedDeviceSession);
        const grant = await grantRepository
          .createQueryBuilder('grant')
          .innerJoinAndSelect('grant.device', 'device')
          .where('grant.token_hash = :tokenHash', {
            tokenHash: this.hash(rawGrant),
          })
          .setLock('pessimistic_write')
          .getOne();

        if (
          !grant ||
          grant.consumedAt ||
          grant.expiresAt.getTime() <= Date.now() ||
          (grant.sourceIp !== null &&
            this.normalizeIp(grant.sourceIp) !== this.normalizeIp(ipAddress)) ||
          grant.device.status !== 'ACTIVE' ||
          grant.device.certificateNotAfter.getTime() <= Date.now()
        ) {
          throw new UnauthorizedException(
            'Одноразовый grant устройства недействителен, истёк или уже использован',
          );
        }

        grant.consumedAt = new Date();
        grant.consumedByUsername = username;
        grant.consumedByCertificateSerial = normalizedUserSerial;
        await grantRepository.save(grant);

        const session = await sessionRepository.save({
          device: grant.device,
          tokenHash: this.hash(sessionToken),
          username,
          userCertificateSerial: normalizedUserSerial,
          sourceIp: this.normalizeIp(ipAddress),
          expiresAt: sessionExpiresAt,
          lastSeenAt: new Date(),
          revokedAt: null,
        });
        return { grant, session };
      });
    } catch (error: unknown) {
      await this.recordAuthenticationFailure(
        username,
        ipAddress,
        error instanceof Error
          ? error.message
          : 'Не удалось создать пользовательскую сессию на доверенном рабочем месте',
      );
      throw error;
    }

    await this.audit.record({
      correlationId: result.grant.id,
      sessionId: result.session.id,
      eventTypeCode: 'TRUSTED_DEVICE_AUTH_SUCCEEDED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'authenticate_device',
      objectTypeCode: 'TRUSTED_DEVICE',
      actorUsername: username,
      objectName: result.grant.device.name,
      ipAddress,
      message: `Открыта пользовательская сессия на доверенном устройстве ${result.grant.device.id}; постоянная привязка пользователя к устройству не создаётся`,
    });

    return {
      token: sessionToken,
      expiresAt: sessionExpiresAt,
      deviceId: result.grant.device.id,
      deviceName: result.grant.device.name,
    };
  }

  async assertTrustedRequest(
    request: TrustedRequest,
    username: string,
    userCertificateSerial: string,
  ): Promise<void> {
    if (!this.isRequired() || this.isSessionExemptPath(request.path)) return;

    const token = readCookieValue(
      request.headers.cookie,
      this.config.get<string>(
        'TRUSTED_DEVICE_SESSION_COOKIE',
        TRUSTED_DEVICE_SESSION_COOKIE,
      ),
    );
    if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) {
      throw new UnauthorizedException(
        'Сначала подтвердите доверенное рабочее место через отдельный mTLS-контур',
      );
    }

    const authenticated = await this.authenticateSession(token, request.ip);
    const normalizedSerial = normalizeCertificateSerialNumber(
      userCertificateSerial,
    );
    if (
      authenticated.username.toLowerCase() !== username.toLowerCase() ||
      normalizeCertificateSerialNumber(authenticated.userCertificateSerial) !==
        normalizedSerial
    ) {
      throw new UnauthorizedException(
        'Сессия доверенного рабочего места недействительна или не соответствует пользовательскому сертификату',
      );
    }

    request.trustedDeviceId = authenticated.deviceId;
    request.trustedDeviceName = authenticated.deviceName;
  }

  async authenticateSession(
    rawToken: string,
    ipAddress?: string,
  ): Promise<AuthenticatedTrustedDeviceSession> {
    if (!/^[A-Za-z0-9_-]{43}$/.test(rawToken)) {
      throw new UnauthorizedException(
        'Сессия доверенного рабочего места недействительна',
      );
    }
    const session = await this.sessions.findOneBy({
      tokenHash: this.hash(rawToken),
    });
    this.assertActiveSession(session, ipAddress);
    await this.touchSession(session);
    return this.sessionResult(rawToken, session);
  }

  async revokeUserCertificateSessions(
    username: string,
    certificateSerial?: string,
  ): Promise<number> {
    const query = this.sessions
      .createQueryBuilder()
      .update(TrustedDeviceSession)
      .set({ revokedAt: new Date() })
      .where('LOWER(username) = :username', {
        username: username.trim().toLowerCase(),
      })
      .andWhere('revoked_at IS NULL')
      .andWhere('expires_at > now()');
    const normalizedSerial = certificateSerial
      ? normalizeCertificateSerialNumber(certificateSerial)
      : '';
    if (normalizedSerial) {
      query.andWhere('user_certificate_serial = :certificateSerial', {
        certificateSerial: normalizedSerial,
      });
    }
    const result = await query.execute();
    return result.affected ?? 0;
  }

  async exchangeSessionToken(
    rawToken: string,
    ipAddress?: string,
  ): Promise<AuthenticatedTrustedDeviceSession> {
    if (!/^[A-Za-z0-9_-]{43}$/.test(rawToken)) {
      throw new UnauthorizedException('Одноразовый токен входа недействителен');
    }
    const replacement = randomBytes(32).toString('base64url');
    const session = await this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(TrustedDeviceSession);
      const locked = await repository
        .createQueryBuilder('session')
        .innerJoinAndSelect('session.device', 'device')
        .where('session.token_hash = :tokenHash', {
          tokenHash: this.hash(rawToken),
        })
        .setLock('pessimistic_write')
        .getOne();
      this.assertActiveSession(locked, ipAddress);
      locked.tokenHash = this.hash(replacement);
      locked.lastSeenAt = new Date();
      return repository.save(locked);
    });
    await this.devices.update(session.device.id, {
      lastSeenAt: session.lastSeenAt,
    });
    return this.sessionResult(replacement, session);
  }

  async recordAccessDenied(
    username: string,
    ipAddress: string | undefined,
    message: string,
  ): Promise<void> {
    await this.audit
      .record({
        correlationId: randomUUID(),
        eventTypeCode: 'TRUSTED_DEVICE_ACCESS_DENIED',
        resultCode: 'DENY',
        severityCode: 'WARN',
        actionCode: 'authenticate_device',
        objectTypeCode: 'TRUSTED_DEVICE',
        actorUsername: username || 'unknown',
        ipAddress,
        message: message.slice(0, 500),
      })
      .catch(() => undefined);
  }

  private async recordDeviceFailure(
    deviceId: string,
    ipAddress: string | undefined,
    message: string,
  ): Promise<void> {
    await this.audit
      .record({
        correlationId: randomUUID(),
        eventTypeCode: 'TRUSTED_DEVICE_AUTH_FAILED',
        resultCode: 'DENY',
        severityCode: 'WARN',
        actionCode: 'authenticate_device',
        objectTypeCode: 'TRUSTED_DEVICE',
        actorUsername: `device:${deviceId || 'unknown'}`,
        objectName: deviceId || undefined,
        ipAddress,
        message,
      })
      .catch(() => undefined);
  }

  private async recordAuthenticationFailure(
    username: string,
    ipAddress: string | undefined,
    message: string,
  ): Promise<void> {
    await this.audit
      .record({
        correlationId: randomUUID(),
        eventTypeCode: 'TRUSTED_DEVICE_AUTH_FAILED',
        resultCode: 'DENY',
        severityCode: 'WARN',
        actionCode: 'authenticate_device',
        objectTypeCode: 'TRUSTED_DEVICE',
        actorUsername: username || 'unknown',
        ipAddress,
        message: message.slice(0, 500),
      })
      .catch(() => undefined);
  }

  private hash(value: string): string {
    return createHash('sha256').update(value, 'utf8').digest('base64url');
  }

  private assertActiveSession(
    session: TrustedDeviceSession | null,
    ipAddress?: string,
  ): asserts session is TrustedDeviceSession {
    if (
      !session ||
      session.revokedAt ||
      session.expiresAt.getTime() <= Date.now() ||
      (session.sourceIp !== null &&
        this.normalizeIp(session.sourceIp) !== this.normalizeIp(ipAddress)) ||
      session.device.status !== 'ACTIVE' ||
      session.device.certificateNotAfter.getTime() <= Date.now()
    ) {
      throw new UnauthorizedException(
        'Сессия доверенного рабочего места недействительна',
      );
    }
  }

  private async touchSession(session: TrustedDeviceSession): Promise<void> {
    if (Date.now() - session.lastSeenAt.getTime() < 60_000) return;
    session.lastSeenAt = new Date();
    await this.sessions.save(session);
    await this.devices.update(session.device.id, {
      lastSeenAt: session.lastSeenAt,
    });
  }

  private sessionResult(
    token: string,
    session: TrustedDeviceSession,
  ): AuthenticatedTrustedDeviceSession {
    return {
      token,
      expiresAt: session.expiresAt,
      deviceId: session.device.id,
      deviceName: session.device.name,
      username: session.username,
      userCertificateSerial: session.userCertificateSerial,
    };
  }

  private normalizeIp(value?: string): string | null {
    const normalized = value
      ?.trim()
      .toLowerCase()
      .replace(/^::ffff:/, '');
    if (!normalized) return null;

    // The device agent and the browser can independently choose IPv4 or IPv6
    // for localhost. Both addresses identify the same local workstation.
    return normalized === '::1' ? '127.0.0.1' : normalized;
  }

  private numberSetting(
    name: string,
    fallback: number,
    minimum: number,
    maximum: number,
  ): number {
    const value = Number(this.config.get<string>(name, String(fallback)));
    return Number.isFinite(value)
      ? Math.min(maximum, Math.max(minimum, Math.round(value)))
      : fallback;
  }
}
