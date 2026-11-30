import {
  Body,
  Controller,
  Delete,
  Get,
  Param,
  Post,
  UseGuards,
} from '@nestjs/common';
import {
  ApiTags,
  ApiOperation,
  ApiResponse,
  ApiBearerAuth,
  ApiParam,
} from '@nestjs/swagger';
import { RepositoriesService } from './repositories.service';
import { JwtAuthGuard } from '../auth/guards/jwt-auth.guard';
import { GetUser } from '../auth/decorators/get-user.decorator';
import { ImportRepositoryDto } from './dto/import-repository.dto';

@ApiTags('Repositories')
@ApiBearerAuth('JWT-auth')
@Controller('repositories')
@UseGuards(JwtAuthGuard)
export class RepositoriesController {
  constructor(private readonly repositoriesService: RepositoriesService) {}

  @Get('github')
  @ApiOperation({ summary: 'List repositories from connected GitHub account' })
  @ApiResponse({ status: 200, description: 'List of GitHub repositories' })
  @ApiResponse({ status: 400, description: 'GitHub not connected' })
  async getGitHubRepositories(@GetUser('id') userId: string) {
    return this.repositoriesService.getGitHubRepositories(userId);
  }

  @Post('import')
  @ApiOperation({ summary: 'Import a repository into TrustLayer database' })
  @ApiResponse({ status: 201, description: 'Repository imported successfully' })
  @ApiResponse({ status: 409, description: 'Repository already imported' })
  async importRepository(
    @GetUser('id') userId: string,
    @Body() dto: ImportRepositoryDto,
  ) {
    return this.repositoriesService.importRepository(userId, dto);
  }

  @Get()
  @ApiOperation({ summary: 'List all imported repositories for current user' })
  @ApiResponse({ status: 200, description: 'List of imported repositories' })
  async getUserRepositories(@GetUser('id') userId: string) {
    return this.repositoriesService.getUserRepositories(userId);
  }

  @Get(':id')
  @ApiOperation({ summary: 'Get repository details by ID' })
  @ApiParam({ name: 'id', description: 'Repository ID' })
  @ApiResponse({ status: 200, description: 'Repository details with recent scans' })
  @ApiResponse({ status: 404, description: 'Repository not found' })
  async getRepositoryById(
    @GetUser('id') userId: string,
    @Param('id') id: string,
  ) {
    return this.repositoriesService.getRepositoryById(userId, id);
  }

  @Delete(':id')
  @ApiOperation({ summary: 'Delete an imported repository' })
  @ApiParam({ name: 'id', description: 'Repository ID' })
  @ApiResponse({ status: 200, description: 'Repository removed successfully' })
  @ApiResponse({ status: 404, description: 'Repository not found' })
  async deleteRepository(
    @GetUser('id') userId: string,
    @Param('id') id: string,
  ) {
    return this.repositoriesService.deleteRepository(userId, id);
  }
}
