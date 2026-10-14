import { Injectable, UnauthorizedException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { DataSource, In, Repository } from 'typeorm';
import { randomUUID } from 'node:crypto';

import { AuditService } from '../audit/audit.service';
import { normalizeCertificateSerialNumber } from './certificate-serial';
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
    ipAddress?: string,
  ): Promise<boolean> {
    const normalized = normalizeCertificateSerialNumber(serialNumber);
    const token = await this.repository.findOneBy({
      certificateSerial: normalized,
    });

    // An absent registration classifies the certificate as software/demo.
    // Its local revocation state is evaluated separately by the mTLS guard.
    if (!token) return false;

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

    await this.dataSource.transaction(async (manager) => {
      const changed = await manager
        .getRepository(HardwareToken)
        .update(
          { id: token.id, status: 'FIRST_USE_PENDING' },
          { status: 'ACTIVE', firstUsedAt: new Date() },
        );
      if (changed.affected !== 1) return;

      await manager.query(
        `UPDATE token_enrollment_requests
            SET status = 'ACTIVE', completed_at = now()
          WHERE token_id = $1 AND status = 'FIRST_USE_PENDING'`,
        [token.id],
      );

      await this.auditService.record(
        {
          correlationId: randomUUID(),
          eventTypeCode: 'HARDWARE_TOKEN_FIRST_USE_ACTIVATED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'enroll_hardware_token',
          objectTypeCode: 'HARDWARE_TOKEN',
          actorUsername: identity,
          objectName: token.id,
          ipAddress,
          message:
            'Аппаратный токен активирован при первом успешном mTLS-входе',
        },
        manager,
      );
    });
    return true;
  }
}
