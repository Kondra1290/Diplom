import { Type } from 'class-transformer';
import {
  ArrayMaxSize,
  IsArray,
  IsBoolean,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Max,
  MaxLength,
  Min,
  MinLength,
  ValidateNested,
} from 'class-validator';

export class ManagedAccountDependencyDto {
  @IsString()
  @MinLength(2)
  @MaxLength(64)
  dependencyType!: string;

  @IsString()
  @MinLength(2)
  @MaxLength(512)
  target!: string;

  @IsOptional()
  @IsBoolean()
  enabled?: boolean;
}

export class UpdateManagedAccountLifecycleDto {
  @IsIn([
    'INTERACTIVE_ADMIN',
    'SERVICE_SIMPLE',
    'SERVICE_DEPENDENT',
    'EMERGENCY',
  ])
  accountType!:
    'INTERACTIVE_ADMIN' | 'SERVICE_SIMPLE' | 'SERVICE_DEPENDENT' | 'EMERGENCY';

  @IsIn(['NONE', 'REGISTERED', 'UNKNOWN'])
  dependencyMode!: 'NONE' | 'REGISTERED' | 'UNKNOWN';

  @IsBoolean()
  rotationEnabled!: boolean;

  @IsInt()
  @Min(3600)
  @Max(31536000)
  rotationIntervalSeconds!: number;

  @IsArray()
  @ArrayMaxSize(100)
  @ValidateNested({ each: true })
  @Type(() => ManagedAccountDependencyDto)
  dependencies!: ManagedAccountDependencyDto[];
}
