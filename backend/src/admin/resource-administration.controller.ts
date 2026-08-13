import {
  BadRequestException,
  Body,
  Controller,
  ForbiddenException,
  Get,
  Ip,
  Param,
  Patch,
  Post,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import { CreateResourceDto } from './dto/create-resource.dto';
import { UpdateResourceDto } from './dto/update-resource.dto';
import { ResourceAdministrationService } from './resource-administration.service';
import { CredentialRotationService } from './credential-rotation.service';

@Controller('admin/resources')
@UseGuards(ClientCertificateGuard)
export class ResourceAdministrationController {
  constructor(
    private readonly administrationService: ResourceAdministrationService,
    private readonly credentialRotationService: CredentialRotationService,
    private readonly ldapService: LdapService,
  ) {}

  @Get()
  async list(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);

    return this.administrationService.list();
  }

  @Get('credential-references')
  async listCredentialReferences(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);

    return this.administrationService.listCredentialReferences();
  }

  @Get('rotations')
  async listRotations(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);

    return this.credentialRotationService.list();
  }

  @Post(':code/rotate')
  async rotateCredential(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('code') code: string,
  ) {
    if (!/^[a-z0-9][a-z0-9._-]{1,127}$/.test(code)) {
      throw new BadRequestException('Некорректный код ресурса');
    }

    const actor = await this.requireAdministrator(clientIdentity);

    return this.credentialRotationService.rotate(code, { actor, ipAddress });
  }

  @Post()
  async create(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Body() input: CreateResourceDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);

    return this.administrationService.create(input, { actor, ipAddress });
  }

  @Patch(':code')
  async update(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('code') code: string,
    @Body() input: UpdateResourceDto,
  ) {
    if (!/^[a-z0-9][a-z0-9._-]{1,127}$/.test(code)) {
      throw new BadRequestException('Некорректный код ресурса');
    }

    const actor = await this.requireAdministrator(clientIdentity);

    return this.administrationService.update(code, input, {
      actor,
      ipAddress,
    });
  }

  private async requireAdministrator(
    clientIdentity: string,
  ): Promise<LdapUserIdentity> {
    const identity = await this.ldapService.findIdentity(clientIdentity);

    if (!identity.canManageSystem) {
      throw new ForbiddenException(
        'Управление ресурсами доступно только администраторам системы',
      );
    }

    return identity;
  }
}
