import { IsBoolean, IsNotEmpty, IsOptional, IsString } from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

export class ImportRepositoryDto {
  @ApiProperty({
    example: '123456789',
    description: 'Unique GitHub repository ID',
  })
  @IsString()
  @IsNotEmpty()
  githubId: string;

  @ApiProperty({
    example: 'trustlayer-core',
    description: 'Repository name',
  })
  @IsString()
  @IsNotEmpty()
  name: string;

  @ApiProperty({
    example: 'SwarnaliSahaBristi/trustlayer-core',
    description: 'Full repository name including owner/organization',
  })
  @IsString()
  @IsNotEmpty()
  fullName: string;

  @ApiProperty({
    example: 'https://github.com/SwarnaliSahaBristi/trustlayer-core',
    description: 'Public or private repository web URL',
  })
  @IsString()
  @IsNotEmpty()
  url: string;

  @ApiPropertyOptional({
    example: false,
    description: 'Whether repository is private on GitHub',
    default: false,
  })
  @IsBoolean()
  @IsOptional()
  private?: boolean;
}
