import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  ForbiddenException,
  Get,
  Ip,
  Param,
  Patch,
  Post,
  UseGuards,
} from '@nestjs/common';

import { ClientCertificateGuard } from '../auth/client-certificate.guard';
import { AdministratorStationGuard } from '../auth/administrator-station.guard';
import { ClientIdentity } from '../auth/client-identity.decorator';
import { LdapService, LdapUserIdentity } from '../ldap/ldap.service';
import { CreateLdapUserDto } from './dto/create-ldap-user.dto';
import { UpdateLdapUserAccessDto } from './dto/update-ldap-user-access.dto';
import { UserAdministrationService } from './user-administration.service';

@Controller('admin/users')
@UseGuards(ClientCertificateGuard, AdministratorStationGuard)
export class UserAdministrationController {
  constructor(
    private readonly administrationService: UserAdministrationService,
    private readonly ldapService: LdapService,
  ) {}

  @Get()
  async list(@ClientIdentity() clientIdentity: string) {
    await this.requireAdministrator(clientIdentity);

    return this.administrationService.list();
  }

  @Post()
  async create(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Body() input: CreateLdapUserDto,
  ) {
    const actor = await this.requireAdministrator(clientIdentity);

    return this.administrationService.create(input, { actor, ipAddress });
  }

  @Delete(':username')
  async remove(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('username') username: string,
  ): Promise<void> {
    if (!/^[a-z][a-z0-9._-]{2,63}$/.test(username)) {
      throw new BadRequestException('Некорректное имя пользователя');
    }

    const actor = await this.requireAdministrator(clientIdentity);

    if (actor.username === username) {
      throw new BadRequestException(
        'Нельзя удалить пользователя текущей административной сессии',
      );
    }

    await this.administrationService.remove(username, {
      actor,
      ipAddress,
    });
  }

  @Patch(':username/access')
  async updateAccess(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('username') username: string,
    @Body() input: UpdateLdapUserAccessDto,
  ) {
    if (!/^[a-z][a-z0-9._-]{2,63}$/.test(username)) {
      throw new BadRequestException('Некорректное имя пользователя');
    }

    const actor = await this.requireAdministrator(clientIdentity);

    return this.administrationService.updateAccess(username, input, {
      actor,
      ipAddress,
    });
  }

  @Post(':username/sessions/terminate')
  async terminateSessions(
    @ClientIdentity() clientIdentity: string,
    @Ip() ipAddress: string,
    @Param('username') username: string,
  ): Promise<{ closedSessions: number }> {
    if (!/^[a-z][a-z0-9._-]{2,63}$/.test(username)) {
      throw new BadRequestException('Некорректное имя пользователя');
    }

    const actor = await this.requireAdministrator(clientIdentity);

    return this.administrationService.terminateSessions(username, {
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
        'Управление пользователями доступно только администраторам системы',
      );
    }

    return identity;
  }
}
