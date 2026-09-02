import { IsIn, IsString, Matches, MaxLength, MinLength } from 'class-validator';

export class CreatePostgresManagedAccountDto {
  @IsString()
  @MinLength(3)
  @MaxLength(31)
  @Matches(/^[a-z][a-z0-9_]*$/, {
    message:
      'Имя роли должно начинаться с латинской буквы и содержать только строчные латинские буквы, цифры и подчёркивание',
  })
  username!: string;

  @IsIn(['query_only', 'developer', 'delegated_admin'])
  privilegeProfile!: 'query_only' | 'developer' | 'delegated_admin';
}
