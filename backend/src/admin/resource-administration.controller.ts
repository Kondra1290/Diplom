import {
  BadRequestException,
  Body,
  Controller,
  ForbiddenException,
  Get,
  Ip,
  Param,
  ParseUUIDPipe,
  Patch,
  Post,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { AdministratorStationGuard } from '../auth/administrator-station.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import { CreateResourceDto } from './dto/create-resource.dto';
import { AnalyzeResourceTargetDto } from './dto/analyze-resource-target.dto';
import { UpdateResourceDto } from './dto/update-resource.dto';
import { RotateCredentialDto } from './dto/rotate-credential.dto';
import { UpdateManagedAccountLifecycleDto } from './dto/update-managed-account-lifecycle.dto';
import { ResourceAdministrationService } from './resource-administration.service';
import { CredentialRotationService } from './credential-rotation.service';

@Controller('admin/resources')
@UseGuards(ClientCertificateGuard, AdministratorStationGuard)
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

  @Get('connector-profiles')
  async listConnectorProfiles(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);

    return this.administrationService.listConnectorProfiles();
  }

  @Post('analyze-target')
  async analyzeTarget(
    @ClientIdentity() clientIdentity: string,
    @Body() input: AnalyzeResourceTargetDto,
  ) {
    await this.requireAdministrator(clientIdentity);

    return this.administrationService.analyzeTarget(
      input.targetUrl,
      input.connectorType,
    );
  }

  @Get('rotations')
  async listRotations(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);

    return this.credentialRotationService.list();
  }

  @Patch('credential-references/:id/lifecycle')
  async updateManagedAccountLifecycle(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe({ version: '4' })) id: string,
    @Body() input: UpdateManagedAccountLifecycleDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);

    return this.administrationService.updateManagedAccountLifecycle(id, input, {
      actor,
      ipAddress,
    });
  }

  @Post('credential-references/:id/verify')
  async verifyManagedAccount(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('id', new ParseUUIDPipe({ version: '4' })) id: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);

    return this.credentialRotationService.verifyManagedAccount(id, {
      actor,
      ipAddress,
    });
  }

  @Post('rotations/:jobId/retry')
  async retryRotationRecovery(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('jobId', new ParseUUIDPipe({ version: '4' })) jobId: string,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);

    return this.credentialRotationService.retryRecovery(jobId, {
      actor,
      ipAddress,
    });
  }

  @Post(':code/rotate')
  async rotateCredential(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('code') code: string,
    @Body() input: RotateCredentialDto,
  ) {
    if (!/^[a-z0-9][a-z0-9._-]{1,127}$/.test(code)) {
      throw new BadRequestException('Некорректный код ресурса');
    }

    const actor = await this.requireAdministrator(clientIdentity);

    return this.credentialRotationService.rotate(code, {
      actor,
      ipAddress,
      confirmPrivileged: input.confirmPrivileged === true,
    });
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
