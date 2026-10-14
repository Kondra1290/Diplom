import {
  ConflictException,
  HttpException,
  HttpStatus,
  Injectable,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import {
  createHash,
  randomBytes,
  randomUUID,
  timingSafeEqual,
  verify as verifySignature,
  X509Certificate,
} from 'node:crypto';
import { DataSource, In, IsNull, MoreThan, Repository } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { HardwareToken } from '../auth/hardware-token.entity';
import {
  BeginTokenSetupDto,
  CompleteTokenSetupDto,
} from './dto/token-enrollment.dto';
import { TokenSetupChallenge } from './token-setup-challenge.entity';

export interface TokenSetupResult {
  certificate: string;
  certificateChain: string;
  certificateFingerprint: string;
  certificateNotAfter: string;
}

@Injectable()
export class TokenSetupService {
  constructor(
    @InjectRepository(HardwareToken)
    private readonly tokens: Repository<HardwareToken>,
    private readonly dataSource: DataSource,
    private readonly auditService: AuditService,
  ) {}

  async health(): Promise<{ status: 'ready' }> {
    await this.dataSource.query('SELECT 1');
    return { status: 'ready' };
  }

  async begin(
    input: BeginTokenSetupDto,
    ipAddress?: string,
  ): Promise<{ setupId: string; challenge: string }> {
    const token = await this.tokens.findOne({
      where: {
        publicKeyFingerprint: input.publicKeyFingerprint,
        status: In(['FIRST_USE_PENDING', 'ACTIVE']),
      },
    });
    if (!token) {
      throw new NotFoundException(
        'Активный аппаратный токен с таким открытым ключом не найден',
      );
    }

    const now = new Date();
    const challenges = this.dataSource.getRepository(TokenSetupChallenge);
    await challenges
      .createQueryBuilder()
      .delete()
      .where('token_id = :tokenId', { tokenId: token.id })
      .andWhere('(expires_at <= :now OR consumed_at IS NOT NULL)', { now })
      .execute();

    const activeChallenges = await challenges.count({
      where: {
        tokenId: token.id,
        consumedAt: IsNull(),
        expiresAt: MoreThan(now),
      },
    });
    if (activeChallenges >= 3) {
      throw new HttpException(
        'Для токена уже выдано максимальное количество активных challenge',
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }
    if (ipAddress) {
      const recentRequests = await challenges.count({
        where: {
          requestedIp: ipAddress,
          createdAt: MoreThan(new Date(now.getTime() - 60_000)),
        },
      });
      if (recentRequests >= 10) {
        throw new HttpException(
          'Слишком много запросов настройки токена',
          HttpStatus.TOO_MANY_REQUESTS,
        );
      }
    }

    const challenge = randomBytes(32);
    const setup = await challenges.save(
      challenges.create({
        tokenId: token.id,
        challengeHash: createHash('sha256')
          .update(challenge)
          .digest('base64url'),
        expiresAt: new Date(now.getTime() + 5 * 60 * 1000),
        attempts: 0,
        consumedAt: null,
        requestedIp: ipAddress ?? null,
      }),
    );
    return {
      setupId: setup.id,
      challenge: challenge.toString('base64'),
    };
  }

  async complete(
    setupId: string,
    input: CompleteTokenSetupDto,
    ipAddress?: string,
  ): Promise<TokenSetupResult> {
    const result = await this.dataSource.transaction(async (manager) => {
      const repository = manager.getRepository(TokenSetupChallenge);
      const setup = await repository
        .createQueryBuilder('setup')
        .addSelect('setup.challengeHash')
        .innerJoinAndSelect('setup.token', 'token')
        .addSelect(['token.certificatePem', 'token.certificateChainPem'])
        .where('setup.id = :setupId', { setupId })
        .setLock('pessimistic_write')
        .getOne();
      if (!setup) return { ok: false, error: 'NOT_FOUND' } as const;
      if (
        setup.consumedAt ||
        setup.expiresAt.getTime() <= Date.now() ||
        setup.attempts >= 5
      ) {
        setup.consumedAt ??= new Date();
        await repository.save(setup);
        return { ok: false, error: 'EXPIRED' } as const;
      }
      if (!['FIRST_USE_PENDING', 'ACTIVE'].includes(setup.token.status)) {
        return { ok: false, error: 'TOKEN_UNAVAILABLE' } as const;
      }
      if (!setup.token.certificatePem) {
        return { ok: false, error: 'CERTIFICATE_MISSING' } as const;
      }

      const challenge = Buffer.from(input.challenge, 'base64');
      const challengeHash = createHash('sha256')
        .update(challenge)
        .digest('base64url');
      const signatureValid =
        this.safeEqual(challengeHash, setup.challengeHash) &&
        verifySignature(
          'sha256',
          challenge,
          new X509Certificate(setup.token.certificatePem).publicKey,
          Buffer.from(input.signature, 'base64'),
        );
      if (!signatureValid) {
        setup.attempts = Math.min(5, setup.attempts + 1);
        if (setup.attempts >= 5) setup.consumedAt = new Date();
        await repository.save(setup);
        return { ok: false, error: 'INVALID_PROOF' } as const;
      }

      setup.consumedAt = new Date();
      await repository.save(setup);
      await this.auditService.record(
        {
          correlationId: randomUUID(),
          eventTypeCode: 'HARDWARE_TOKEN_CERTIFICATE_SETUP_COMPLETED',
          resultCode: 'SUCCESS',
          severityCode: 'INFO',
          actionCode: 'enroll_hardware_token',
          objectTypeCode: 'HARDWARE_TOKEN',
          actorUsername: setup.token.ownerUsername,
          objectName: setup.token.id,
          ipAddress,
          message:
            'Публичный сертификат повторно выдан после proof-of-possession аппаратного ключа',
        },
        manager,
      );
      return {
        ok: true,
        value: {
          certificate: setup.token.certificatePem,
          certificateChain: setup.token.certificateChainPem ?? '',
          certificateFingerprint: setup.token.certificateFingerprint,
          certificateNotAfter: setup.token.certificateNotAfter.toISOString(),
        },
      } as const;
    });

    if (result.ok) return result.value;
    if (result.error === 'NOT_FOUND' || result.error === 'TOKEN_UNAVAILABLE') {
      throw new NotFoundException('Аппаратный токен недоступен для настройки');
    }
    if (result.error === 'CERTIFICATE_MISSING') {
      throw new ConflictException(
        'Для токена отсутствует сохранённый публичный сертификат; требуется перевыпуск',
      );
    }
    if (result.error === 'INVALID_PROOF') {
      throw new UnauthorizedException(
        'Токен не подтвердил владение закрытым ключом',
      );
    }
    throw new UnauthorizedException('Challenge настройки токена истёк');
  }

  private safeEqual(left: string, right: string): boolean {
    const leftBuffer = Buffer.from(left);
    const rightBuffer = Buffer.from(right);
    return (
      leftBuffer.length === rightBuffer.length &&
      timingSafeEqual(leftBuffer, rightBuffer)
    );
  }
}
