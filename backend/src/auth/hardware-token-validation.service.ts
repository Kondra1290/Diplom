import { Injectable, UnauthorizedException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, In, Repository } from 'typeorm';
import { randomUUID } from 'node:crypto';

import { AuditService } from '../audit/audit.service';
import {
  normalizeCertificateFingerprint,
  normalizeCertificateSerialNumber,
} from './certificate-serial';
import { HardwareToken } from './hardware-token.entity';

@Injectable()
export class HardwareTokenValidationService {
  constructor(
    @InjectRepository(HardwareToken)
    private readonly repository: Repository<HardwareToken>,
    private readonly dataSource: DataSource,
    private readonly auditService: AuditService,
  ) {}

  async listRegisteredCertificateSerials(): Promise<string[]> {
    const tokens = await this.repository.find({
      select: { certificateSerial: true },
    });
    return tokens.map((token) => token.certificateSerial);
  }

  async isRegisteredCertificate(serialNumber: string): Promise<boolean> {
    return this.repository.exists({
      where: {
        certificateSerial: normalizeCertificateSerialNumber(serialNumber),
      },
    });
  }

  async isQuarantinedCertificate(serialNumber: string): Promise<boolean> {
    const normalized = normalizeCertificateSerialNumber(serialNumber);
    if (!normalized) return true;
    const rows: Array<{ present: boolean }> = await this.dataSource.query(
      `SELECT EXISTS (
         SELECT 1
         FROM hardware_token_certificate_quarantine
         WHERE certificate_serial = $1
       ) AS present`,
      [normalized],
    );
    return rows[0]?.present === true;
  }

  async hasBoundTokenForOwner(identity: string): Promise<boolean> {
    return this.repository.exists({
      where: {
        ownerUsername: identity.trim().toLowerCase(),
        status: In(['FIRST_USE_PENDING', 'ACTIVE', 'SUSPENDED']),
      },
    });
  }

  async validateAndActivateFirstUse(
    identity: string,
    serialNumber: string,
    certificateFingerprint: string,
    ipAddress?: string,
  ): Promise<boolean> {
    const normalized = normalizeCertificateSerialNumber(serialNumber);
    const token = await this.repository.findOneBy({
      certificateSerial: normalized,
    });

    // An absent registration classifies the certificate as software/demo.
    // Its local revocation state is evaluated separately by the mTLS guard.
    if (!token) return false;

    if (
      !certificateFingerprint ||
      normalizeCertificateFingerprint(token.certificateFingerprint) !==
        normalizeCertificateFingerprint(certificateFingerprint)
    ) {
      throw new UnauthorizedException(
        'Отпечаток аппаратного сертификата не соответствует зарегистрированному токену',
      );
    }

    if (token.ownerUsername !== identity) {
      throw new UnauthorizedException(
        'Аппаратный сертификат зарегистрирован для другого пользователя',
      );
    }

    if (token.status === 'REPLACED') {
      throw new UnauthorizedException(
        'Браузер предъявил заменённый сертификат аппаратного токена. Полностью перезапустите браузер и выберите сертификат текущего владельца токена',
      );
    }

    if (token.status === 'UNBOUND') {
      throw new UnauthorizedException(
        'Аппаратный токен отвязан от пользователя',
      );
    }

    if (token.status === 'SUSPENDED' || token.status === 'REVOKED') {
      throw new UnauthorizedException(
        'Аппаратный токен приостановлен или отозван',
      );
    }

    if (token.certificateNotAfter.getTime() <= Date.now()) {
      throw new UnauthorizedException('Срок действия сертификата токена истёк');
    }

    if (token.status !== 'FIRST_USE_PENDING') return true;

    const outcome = await this.dataSource.transaction(async (manager) => {
      const tokenRepository = manager.getRepository(HardwareToken);
      const current = await tokenRepository
        .createQueryBuilder('token')
        .where('token.id = :id', { id: token.id })
        .setLock('pessimistic_write')
        .getOne();
      if (!current) return 'UNAVAILABLE' as const;
      if (current.status === 'ACTIVE') return 'ACTIVE' as const;
      if (current.status !== 'FIRST_USE_PENDING') {
        return 'UNAVAILABLE' as const;
      }

      const enrollments: Array<{
        id: string;
        activation_expires_at: Date | string | null;
      }> = await manager.query(
        `SELECT id, activation_expires_at
           FROM token_enrollment_requests
          WHERE token_id = $1
            AND status = 'FIRST_USE_PENDING'
          ORDER BY requested_at DESC
          LIMIT 1
          FOR UPDATE`,
        [current.id],
      );
      const enrollment = enrollments[0];
      const activationExpiresAt = enrollment?.activation_expires_at
        ? new Date(enrollment.activation_expires_at)
        : null;
      if (
        !enrollment ||
        !activationExpiresAt ||
        activationExpiresAt.getTime() <= Date.now()
      ) {
        current.status = 'REVOKED';
        current.revokedAt = new Date();
        await tokenRepository.save(current);
        if (enrollment) {
          await manager.query(
            `UPDATE token_enrollment_requests
                SET status = 'EXPIRED',
                    completed_at = now(),
                    failure_code = 'FIRST_USE_TIMEOUT',
                    failure_message = 'Токен не был активирован первым входом в течение десяти минут после подтверждения владения ключом'
              WHERE id = $1 AND status = 'FIRST_USE_PENDING'`,
            [enrollment.id],
          );
        }
        await this.auditService.record(
          {
            correlationId: enrollment?.id ?? randomUUID(),
            eventTypeCode: 'TOKEN_ENROLLMENT_ACTIVATION_EXPIRED',
            resultCode: 'DENY',
            severityCode: 'WARN',
            actionCode: 'enroll_hardware_token',
            objectTypeCode: 'HARDWARE_TOKEN',
            actorUsername: identity,
            objectName: current.id,
            ipAddress,
            message:
              'Первый вход выполнен после завершения срока активации токена',
          },
          manager,
        );
        return 'EXPIRED' as const;
      }

      current.status = 'ACTIVE';
      current.firstUsedAt = new Date();
      await tokenRepository.save(current);
      await manager.query(
        `UPDATE token_enrollment_requests
            SET status = 'ACTIVE', completed_at = now()
          WHERE id = $1 AND status = 'FIRST_USE_PENDING'`,
        [enrollment.id],
      );
      await this.auditService.record(
        {
          correlationId: enrollment.id,
          eventTypeCode: 'HARDWARE_TOKEN_FIRST_USE_ACTIVATED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'enroll_hardware_token',
          objectTypeCode: 'HARDWARE_TOKEN',
          actorUsername: identity,
          objectName: current.id,
          ipAddress,
          message:
            'Аппаратный токен активирован при первом успешном mTLS-входе',
        },
        manager,
      );
      return 'ACTIVATED' as const;
    });
    if (outcome === 'EXPIRED') {
      throw new UnauthorizedException(
        'Срок активации аппаратного токена истёк; создайте новую заявку',
      );
    }
    if (outcome === 'UNAVAILABLE') {
      throw new UnauthorizedException(
        'Аппаратный токен больше не ожидает активации',
      );
    }
    return true;
  }
}
