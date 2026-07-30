import { Injectable, ServiceUnavailableException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { RevokedClientCertificate } from './revoked-client-certificate.entity';

export function normalizeCertificateSerialNumber(serialNumber: string): string {
  return serialNumber.replaceAll(':', '').trim().toUpperCase();
}

@Injectable()
export class CertificateRevocationService {
  constructor(
    @InjectRepository(RevokedClientCertificate)
    private readonly repository: Repository<RevokedClientCertificate>,
  ) {}

  async isRevoked(serialNumber: string): Promise<boolean> {
    const normalizedSerialNumber =
      normalizeCertificateSerialNumber(serialNumber);

    if (!normalizedSerialNumber) {
      return true;
    }

    try {
      return await this.repository.exists({
        where: {
          serialNumber: normalizedSerialNumber,
          active: true,
        },
      });
    } catch {
      throw new ServiceUnavailableException(
        'Проверка статуса клиентского сертификата временно недоступна',
      );
    }
  }
}
