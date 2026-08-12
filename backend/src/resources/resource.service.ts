import { Injectable, NotFoundException, OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';

import { Resource } from './resource.entity';
import { CredentialReference } from './credential-reference.entity';

export interface ResourceSummary {
  code: string;
  name: string;
  description: string | null;
  allowedAction: string;
  connectorType: string;
  sessionTtlSeconds: number;
  active: boolean;
}

@Injectable()
export class ResourceService implements OnModuleInit {
  constructor(
    @InjectRepository(Resource)
    private readonly resourceRepository: Repository<Resource>,
    @InjectRepository(CredentialReference)
    private readonly credentialReferenceRepository: Repository<CredentialReference>,
    private readonly configService: ConfigService,
  ) {}

  async onModuleInit(): Promise<void> {
    const defaultResources: Array<Partial<Resource> & Pick<Resource, 'code'>> =
      [
        {
          code: 'test-app',
          name: 'Тестовое приложение',
          description:
            'Интерактивное приложение с серверной cookie-сессией для сотрудников',
          vaultMount:
            this.configService.get<string>('VAULT_SECRET_MOUNT') ?? 'secret',
          vaultPath:
            this.configService.get<string>('VAULT_SECRET_PATH') ?? 'test-app',
          allowedAction: 'open_session',
          connectorType: 'demo_cookie_proxy',
          targetUrl: 'https://192.168.56.11:8443/test-app/',
          sessionTtlSeconds: 300,
          active: true,
        },
        {
          code: 'admin-panel',
          name: 'Административное демо-приложение',
          description:
            'Целевой демонстрационный ресурс для проверки доступа администратора; не является консолью управления Password Manager',
          vaultMount: 'secret',
          vaultPath: 'admin-panel',
          allowedAction: 'open_session',
          connectorType: 'demo_cookie_proxy',
          targetUrl: 'https://192.168.56.11:8443/admin-panel/',
          sessionTtlSeconds: 300,
          active: true,
        },
      ];

    for (const resource of defaultResources) {
      const exists = await this.resourceRepository.exists({
        where: { code: resource.code },
      });

      if (!exists) {
        const credentialReference =
          await this.credentialReferenceRepository.findOneBy({
            vaultMount: resource.vaultMount,
            vaultPath: resource.vaultPath,
            active: true,
          });

        if (!credentialReference) {
          throw new Error(
            `Credential reference is missing for default resource ${resource.code}`,
          );
        }

        resource.credentialReferenceId = credentialReference.id;
        await this.resourceRepository.save(resource);
      }
    }
  }

  async listActive(): Promise<ResourceSummary[]> {
    const resources = await this.resourceRepository.find({
      where: { active: true },
      order: { name: 'ASC' },
    });

    return resources.map((resource) => this.toSummary(resource));
  }

  async listAll(): Promise<ResourceSummary[]> {
    const resources = await this.resourceRepository.find({
      order: { name: 'ASC' },
    });

    return resources.map((resource) => this.toSummary(resource));
  }

  private toSummary(resource: Resource): ResourceSummary {
    return {
      code: resource.code,
      name: resource.name,
      description: resource.description,
      allowedAction: resource.allowedAction,
      connectorType: resource.connectorType,
      sessionTtlSeconds: resource.sessionTtlSeconds,
      active: resource.active,
    };
  }

  async findActiveByCode(code: string): Promise<Resource> {
    const resource = await this.resourceRepository.findOne({
      where: { code, active: true },
    });

    if (!resource) {
      throw new NotFoundException('Запрошенный ресурс не найден');
    }

    const credentialReference =
      await this.credentialReferenceRepository.findOneBy({
        id: resource.credentialReferenceId,
        active: true,
      });

    if (!credentialReference) {
      throw new NotFoundException(
        'Служебная учётная запись ресурса недоступна',
      );
    }

    resource.vaultMount = credentialReference.vaultMount;
    resource.vaultPath = credentialReference.vaultPath;

    return resource;
  }
}
