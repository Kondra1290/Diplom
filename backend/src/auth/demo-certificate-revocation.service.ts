import { Injectable, ServiceUnavailableException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { normalizeCertificateSerialNumber } from './certificate-serial';
import { DemoCertificateRevocation } from './demo-certificate-revocation.entity';

@Injectable()
export class DemoCertificateRevocationService {
  constructor(
    @InjectRepository(DemoCertificateRevocation)
    private readonly repository: Repository<DemoCertificateRevocation>,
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
        'Проверка локального статуса демонстрационного сертификата временно недоступна',
      );
    }
  }
}
