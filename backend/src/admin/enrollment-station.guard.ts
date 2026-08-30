import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { TLSSocket } from 'node:tls';
import { Repository } from 'typeorm';

import { AuthenticatedRequest } from '../auth/client-identity.decorator';
import {
  CertificateRevocationService,
  normalizeCertificateSerialNumber,
} from '../auth/certificate-revocation.service';
import { EnrollmentStation } from './token-enrollment.entity';

export interface EnrollmentStationRequest extends AuthenticatedRequest {
  enrollmentStationId?: string;
}

@Injectable()
export class EnrollmentStationGuard implements CanActivate {
  constructor(
    @InjectRepository(EnrollmentStation)
    private readonly stations: Repository<EnrollmentStation>,
    private readonly certificateRevocations: CertificateRevocationService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context
      .switchToHttp()
      .getRequest<EnrollmentStationRequest>();
    const socket = request.socket;
    if (!(socket instanceof TLSSocket) || !socket.authorized) {
      throw new UnauthorizedException(
        'Enrollment Station должна предъявить доверенный клиентский сертификат',
      );
    }
    const peer = socket.getPeerCertificate();
    const serial = normalizeCertificateSerialNumber(peer.serialNumber ?? '');
    if (!serial) {
      throw new UnauthorizedException(
        'Сертификат Enrollment Station не содержит серийный номер',
      );
    }
    if (await this.certificateRevocations.isRevoked(serial)) {
      throw new UnauthorizedException(
        'Сертификат Enrollment Station приостановлен или отозван',
      );
    }
    const station = await this.stations.findOneBy({
      certificateSerial: serial,
      active: true,
    });
    if (!station) {
      throw new UnauthorizedException(
        'Enrollment Station не зарегистрирована или отключена',
      );
    }
    request.enrollmentStationId = station.id;
    request.clientIdentity = `enrollment-station:${station.id}`;
    request.clientCertificateSerialNumber = serial;
    return true;
  }
}
