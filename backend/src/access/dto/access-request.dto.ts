import { IsIn, IsNotEmpty, IsString } from 'class-validator';

export class AccessRequestDto {
  @IsString()
  @IsNotEmpty()
  resource!: string;

  @IsIn(['open_session'])
  action!: 'open_session';
}
