import {
  createHash,
  randomBytes,
  randomUUID,
  verify as verifySignature,
  X509Certificate,
} from 'node:crypto';

import {
  ConflictException,
  Injectable,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { EntityManager, Not, Repository } from 'typeorm';

import { AuditService } from '../audit/audit.service';
import { normalizeCertificateSerialNumber } from '../auth/certificate-serial';
import { VaultService } from '../integrations/vault.service';
import type { LdapUserIdentity } from '../ldap/ldap.service';
import {
  ActivateTrustedDeviceDto,
  IssueTrustedDeviceCertificateDto,
} from './dto/trusted-device.dto';
import { TrustedDevice } from './trusted-device.entity';

interface AdministrationContext {
  actor: LdapUserIdentity;
  ipAddress?: string;
}

export interface TrustedDeviceSummary {
  id: string;
  name: string;
  platform: string;
  assuranceLevel: string;
  status: string;
  publicKeyFingerprint: string;
  certificateSerial: string;
  certificateFingerprint: string;
  certificateNotAfter: Date;
  registeredBy: string;
  registeredAt: Date;
  activatedAt: Date | null;
  lastSeenAt: Date | null;
}

@Injectable()
export class TrustedDeviceService {
  constructor(
    @InjectRepository(TrustedDevice)
    private readonly devices: Repository<TrustedDevice>,
    private readonly vaultService: VaultService,
    private readonly auditService: AuditService,
  ) {}

  async list(): Promise<TrustedDeviceSummary[]> {
    return (
      await this.devices
        .createQueryBuilder('device')
        .where("device.status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')")
        .andWhere(
          `NOT EXISTS (
             SELECT 1
               FROM trusted_device_enrollments enrollment
               JOIN trusted_device_enrollment_requests request
                 ON request.enrollment_id = enrollment.id
              WHERE enrollment.device_id = device.id
                AND request.status <> 'COMPLETED'
           )`,
        )
        .orderBy('device.registeredAt', 'DESC')
        .getMany()
    ).map((device) => this.toSummary(device));
  }

  async assertInitialBootstrapIssuanceAllowed(): Promise<void> {
    if ((await this.devices.count()) !== 0) {
      throw new ConflictException(
        'Прямая выдача сертификата доступна только для первого рабочего места; создайте согласуемую заявку добавления',
      );
    }
  }

  async assertInitialBootstrapActivationAllowed(id: string): Promise<void> {
    const device = await this.devices.findOneBy({ id });
    if (
      !device ||
      device.status !== 'PENDING_PROOF' ||
      (await this.devices.count({ where: { id: Not(id) } })) !== 0
    ) {
      throw new ConflictException(
        'Прямая активация доступна только для первого bootstrap-рабочего места',
      );
    }
  }

  async verifyWorkstationProof(
    id: string,
    challenge: Buffer,
    signature: Buffer,
  ): Promise<TrustedDeviceSummary> {
    const device = await this.devices
      .createQueryBuilder('device')
      .addSelect('device.certificatePem')
      .where('device.id = :id', { id })
      .getOne();
    if (!device)
      throw new NotFoundException('Доверенное устройство не найдено');
    if (device.status !== 'ACTIVE') {
      throw new UnauthorizedException(
        'Рабочее место не имеет активного доверия',
      );
    }
    if (!['WINDOWS', 'LINUX'].includes(device.platform)) {
      throw new ConflictException(
        'Автоматическая установка поддерживает только доверенные Windows- и Linux-устройства',
      );
    }
    if (!['TPM_DECLARED', 'TPM_ATTESTED'].includes(device.assuranceLevel)) {
      throw new UnauthorizedException(
        'Для автоматической установки требуется доверенное рабочее место с TPM-ключом',
      );
    }
    if (device.certificateNotAfter.getTime() <= Date.now()) {
      throw new UnauthorizedException(
        'Сертификат доверенного устройства истёк',
      );
    }
    const certificate = new X509Certificate(device.certificatePem);
    if (
      !verifySignature('sha256', challenge, certificate.publicKey, signature)
    ) {
      throw new UnauthorizedException(
        'Рабочее место не подтвердило владение зарегистрированным TPM-ключом',
      );
    }
    device.lastSeenAt = new Date();
    return this.toSummary(await this.devices.save(device));
  }

  async issueCertificate(
    input: IssueTrustedDeviceCertificateDto,
    context: AdministrationContext,
  ): Promise<{
    device: TrustedDeviceSummary;
    certificate: string;
    certificateChain: string;
    challenge: string;
    localAgentCertificate?: string;
    localAgentCertificateChain?: string;
    localAgentCertificateSerial?: string;
  }> {
    if (await this.devices.existsBy({ id: input.deviceId })) {
      throw new ConflictException(
        'Устройство с таким идентификатором уже зарегистрировано',
      );
    }
    const csr = input.csrPem.trim();
    if (
      !/^-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----[\s\S]+-----END (?:NEW )?CERTIFICATE REQUEST-----$/.test(
        csr,
      )
    ) {
      throw new ConflictException('CSR должен быть PEM-запросом PKCS#10');
    }

    const localAgent = input.localAgentCsrPem
      ? await this.issueLocalAgentServerCertificate(
          input.localAgentCsrPem,
          input.validityDays,
        )
      : undefined;
    const issued = await this.vaultService.signDeviceCertificate(
      csr,
      input.deviceId,
      input.validityDays,
    );
    const certificate = new X509Certificate(issued.certificate);
    const expectedUri = `URI:urn:pam:device:${input.deviceId}`;
    if (
      !certificate.subjectAltName
        ?.split(',')
        .map((item) => item.trim())
        .includes(expectedUri)
    ) {
      throw new ConflictException(
        'Vault выпустил сертификат с неправильным идентификатором устройства',
      );
    }

    const publicKeyDer = certificate.publicKey.export({
      type: 'spki',
      format: 'der',
    });
    const challenge = randomBytes(32);
    const certificateChain = [issued.issuingCa, ...issued.caChain]
      .filter(
        (value, index, values) => value && values.indexOf(value) === index,
      )
      .join('\n');
    const device = this.devices.create({
      id: input.deviceId,
      name: input.name.trim(),
      platform: input.platform,
      assuranceLevel: input.assuranceLevel,
      status: 'PENDING_PROOF',
      publicKeyFingerprint: createHash('sha256')
        .update(publicKeyDer)
        .digest('base64url'),
      certificateSerial: normalizeCertificateSerialNumber(
        certificate.serialNumber,
      ),
      certificateFingerprint: createHash('sha256')
        .update(certificate.raw)
        .digest('base64url'),
      certificateNotAfter: issued.expiresAt,
      certificatePem: issued.certificate,
      certificateChainPem: certificateChain,
      proofChallengeHash: createHash('sha256')
        .update(challenge)
        .digest('base64url'),
      proofExpiresAt: new Date(Date.now() + 10 * 60 * 1000),
      registeredBy: context.actor.username,
      activatedAt: null,
      lastSeenAt: null,
      suspendedAt: null,
      revokedAt: null,
      deletedAt: null,
    });
    const saved = await this.devices.save(device);

    await this.auditService.record({
      correlationId: randomUUID(),
      eventTypeCode: 'DEVICE_CERTIFICATE_ISSUED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'manage_trusted_device',
      objectTypeCode: 'TRUSTED_DEVICE',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: saved.name,
      ipAddress: context.ipAddress,
      message: `Выпущен сертификат устройства ${saved.id}`,
    });

    return {
      device: this.toSummary(saved),
      certificate: issued.certificate,
      certificateChain,
      challenge: challenge.toString('base64'),
      ...(localAgent
        ? {
            localAgentCertificate: localAgent.certificate,
            localAgentCertificateChain: localAgent.certificateChain,
            localAgentCertificateSerial: localAgent.certificateSerial,
          }
        : {}),
    };
  }

  async issueLocalAgentServerCertificate(
    csrPem: string,
    validityDays: number,
  ): Promise<{
    certificate: string;
    certificateChain: string;
    certificateSerial: string;
  }> {
    const csr = csrPem.trim();
    if (
      !/^-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----[\s\S]+-----END (?:NEW )?CERTIFICATE REQUEST-----$/.test(
        csr,
      )
    ) {
      throw new ConflictException(
        'CSR HTTPS-сертификата локального агента должен быть PEM-запросом PKCS#10',
      );
    }
    const issued = await this.vaultService.signLocalAgentServerCertificate(
      csr,
      validityDays,
    );
    const certificate = new X509Certificate(issued.certificate);
    const sans = new Set(
      (certificate.subjectAltName ?? '')
        .split(',')
        .map((item) => item.trim().toLowerCase()),
    );
    if (!sans.has('dns:localhost') || !sans.has('ip address:127.0.0.1')) {
      throw new ConflictException(
        'Vault выпустил HTTPS-сертификат локального агента с неправильным SAN',
      );
    }
    if (!certificate.keyUsage.includes('1.3.6.1.5.5.7.3.1')) {
      throw new ConflictException(
        'Vault выпустил HTTPS-сертификат локального агента без ServerAuth EKU',
      );
    }
    return {
      certificate: issued.certificate,
      certificateChain: [issued.issuingCa, ...issued.caChain]
        .filter(
          (value, index, values) => value && values.indexOf(value) === index,
        )
        .join('\n'),
      certificateSerial: normalizeCertificateSerialNumber(
        certificate.serialNumber,
      ),
    };
  }

  async issueLocalAgentCertificateForDevice(
    id: string,
    csrPem: string,
    requestedValidityDays: number,
    context: AdministrationContext,
  ) {
    const device = await this.devices.findOneBy({ id });
    if (!device) {
      throw new NotFoundException('Доверенное устройство не найдено');
    }
    if (device.status !== 'ACTIVE') {
      throw new ConflictException(
        'HTTPS-сертификат локального агента можно выпустить только для активного устройства',
      );
    }
    const remainingDays = Math.max(
      1,
      Math.ceil(
        (device.certificateNotAfter.getTime() - Date.now()) / 86_400_000,
      ),
    );
    const issued = await this.issueLocalAgentServerCertificate(
      csrPem,
      Math.min(requestedValidityDays, remainingDays),
    );
    await this.auditService.record({
      correlationId: randomUUID(),
      eventTypeCode: 'DEVICE_CERTIFICATE_ISSUED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'manage_trusted_device',
      objectTypeCode: 'TRUSTED_DEVICE',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: device.name,
      ipAddress: context.ipAddress,
      message: `Выпущен HTTPS-сертификат локального агента устройства ${device.id}`,
    });
    return issued;
  }

  async activate(
    id: string,
    input: ActivateTrustedDeviceDto,
    context: AdministrationContext,
  ): Promise<TrustedDeviceSummary> {
    const device = await this.verifyPendingProof(id, input);
    device.status = 'ACTIVE';
    device.activatedAt = new Date();
    device.lastSeenAt = device.activatedAt;
    device.proofChallengeHash = null;
    device.proofExpiresAt = null;
    const saved = await this.devices.save(device);

    await this.auditService.record({
      correlationId: randomUUID(),
      eventTypeCode: 'TRUSTED_DEVICE_ACTIVATED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'manage_trusted_device',
      objectTypeCode: 'TRUSTED_DEVICE',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: saved.name,
      ipAddress: context.ipAddress,
      message: `Владение ключом устройства ${saved.id} подтверждено`,
    });

    return this.toSummary(saved);
  }

  async verifyEnrollmentProof(
    id: string,
    input: ActivateTrustedDeviceDto,
  ): Promise<TrustedDeviceSummary> {
    const device = await this.verifyPendingProof(id, input);
    device.proofChallengeHash = null;
    device.proofExpiresAt = null;
    return this.toSummary(await this.devices.save(device));
  }

  async activateVerifiedEnrollment(
    id: string,
    context: AdministrationContext,
    manager: EntityManager,
  ): Promise<TrustedDeviceSummary> {
    const repository = manager.getRepository(TrustedDevice);
    const device = await repository
      .createQueryBuilder('device')
      .addSelect('device.proofChallengeHash')
      .where('device.id = :id', { id })
      .setLock('pessimistic_write')
      .getOne();
    if (!device) {
      throw new NotFoundException('Доверенное устройство не найдено');
    }
    if (
      device.status !== 'PENDING_PROOF' ||
      device.proofChallengeHash !== null ||
      device.proofExpiresAt !== null
    ) {
      throw new ConflictException(
        'Установка доверенного рабочего места не подтверждена',
      );
    }
    device.status = 'ACTIVE';
    device.activatedAt = new Date();
    device.lastSeenAt = device.activatedAt;
    const saved = await repository.save(device);
    await this.auditService.record(
      {
        correlationId: randomUUID(),
        eventTypeCode: 'TRUSTED_DEVICE_ACTIVATED',
        resultCode: 'SUCCESS',
        severityCode: 'INFO',
        actionCode: 'manage_trusted_device',
        objectTypeCode: 'TRUSTED_DEVICE',
        actorUsername: context.actor.username,
        actorRole: context.actor.role,
        actorGroups: context.actor.groups,
        objectName: saved.name,
        ipAddress: context.ipAddress,
        message: `Установка доверенного рабочего места ${saved.id} завершена`,
      },
      manager,
    );
    return this.toSummary(saved);
  }

  private async verifyPendingProof(
    id: string,
    input: ActivateTrustedDeviceDto,
  ): Promise<TrustedDevice> {
    const device = await this.devices
      .createQueryBuilder('device')
      .addSelect(['device.proofChallengeHash', 'device.certificatePem'])
      .where('device.id = :id', { id })
      .getOne();
    if (!device)
      throw new NotFoundException('Доверенное устройство не найдено');
    if (device.status !== 'PENDING_PROOF') {
      throw new ConflictException(
        'Устройство уже не ожидает подтверждения владения ключом',
      );
    }
    if (
      !device.proofExpiresAt ||
      device.proofExpiresAt.getTime() <= Date.now()
    ) {
      throw new UnauthorizedException(
        'Срок подтверждения владения ключом устройства истёк',
      );
    }

    const challenge = Buffer.from(input.challenge, 'base64');
    const challengeHash = createHash('sha256')
      .update(challenge)
      .digest('base64url');
    if (challengeHash !== device.proofChallengeHash) {
      throw new UnauthorizedException(
        'Предъявлена неизвестная проверочная последовательность',
      );
    }
    const signature = Buffer.from(input.signature, 'base64');
    const certificate = new X509Certificate(device.certificatePem);
    if (
      !verifySignature('sha256', challenge, certificate.publicKey, signature)
    ) {
      throw new UnauthorizedException(
        'Устройство не подтвердило владение закрытым ключом',
      );
    }

    return device;
  }

  async renewProofChallenge(
    id: string,
    context: AdministrationContext,
  ): Promise<{ challenge: string; expiresAt: Date }> {
    const device = await this.devices.findOneBy({ id });
    if (!device) {
      throw new NotFoundException('Доверенное устройство не найдено');
    }
    if (device.status !== 'PENDING_PROOF') {
      throw new ConflictException(
        'Новая проверка доступна только до подтверждения владения ключом',
      );
    }

    const challenge = randomBytes(32);
    device.proofChallengeHash = createHash('sha256')
      .update(challenge)
      .digest('base64url');
    device.proofExpiresAt = new Date(Date.now() + 10 * 60 * 1000);
    await this.devices.save(device);

    await this.auditService.record({
      correlationId: randomUUID(),
      eventTypeCode: 'TRUSTED_DEVICE_PROOF_CHALLENGE_RENEWED',
      resultCode: 'SUCCESS',
      severityCode: 'INFO',
      actionCode: 'manage_trusted_device',
      objectTypeCode: 'TRUSTED_DEVICE',
      actorUsername: context.actor.username,
      actorRole: context.actor.role,
      actorGroups: context.actor.groups,
      objectName: device.name,
      ipAddress: context.ipAddress,
      message: `Обновлена проверка владения ключом устройства ${device.id}`,
    });

    return {
      challenge: challenge.toString('base64'),
      expiresAt: device.proofExpiresAt,
    };
  }

  private toSummary(device: TrustedDevice): TrustedDeviceSummary {
    return {
      id: device.id,
      name: device.name,
      platform: device.platform,
      assuranceLevel: device.assuranceLevel,
      status: device.status,
      publicKeyFingerprint: device.publicKeyFingerprint,
      certificateSerial: device.certificateSerial,
      certificateFingerprint: device.certificateFingerprint,
      certificateNotAfter: device.certificateNotAfter,
      registeredBy: device.registeredBy,
      registeredAt: device.registeredAt,
      activatedAt: device.activatedAt,
      lastSeenAt: device.lastSeenAt,
    };
  }
}
