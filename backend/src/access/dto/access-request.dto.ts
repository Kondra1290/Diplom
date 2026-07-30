import { IsIn, IsNotEmpty, IsString } from 'class-validator';

export class AccessRequestDto {
  @IsString()
  @IsNotEmpty()
  resource!: string;

  @IsIn(['read_secret'])
  action!: 'read_secret';
}
