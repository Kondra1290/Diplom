import 'reflect-metadata';

import { validate } from 'class-validator';

import { CreateLdapUserDto } from './create-ldap-user.dto';

describe('CreateLdapUserDto', () => {
  function createDto(values: Partial<CreateLdapUserDto>): CreateLdapUserDto {
    return Object.assign(new CreateLdapUserDto(), values);
  }

  it('accepts the required identity fields and an optional patronymic', async () => {
    const dto = createDto({
      username: 'petrov2026',
      firstName: 'Пётр',
      middleName: 'Петрович',
      surname: 'Petrov',
      resourceAccesses: [],
    });

    await expect(validate(dto)).resolves.toEqual([]);
  });

  it('accepts an omitted patronymic', async () => {
    const dto = createDto({
      username: 'ivanov1',
      firstName: 'Ivan',
      surname: 'Ivanov',
      resourceAccesses: [],
    });

    await expect(validate(dto)).resolves.toEqual([]);
  });

  it('rejects special characters in the username and non-letter name fields', async () => {
    const errors = await validate(
      createDto({
        username: 'petrov.test',
        firstName: 'Пётр-1',
        middleName: 'Петрович 2',
        surname: 'Petrov_3',
        resourceAccesses: [],
      }),
    );

    expect(errors.map((error) => error.property).sort()).toEqual([
      'firstName',
      'middleName',
      'surname',
      'username',
    ]);
  });

  it('requires username, first name and surname', async () => {
    const errors = await validate(createDto({}));

    expect(errors.map((error) => error.property).sort()).toEqual([
      'firstName',
      'resourceAccesses',
      'surname',
      'username',
    ]);
  });
});
