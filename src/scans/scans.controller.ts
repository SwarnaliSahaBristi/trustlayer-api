import {
  Body,
  Controller,
  Delete,
  Get,
  Param,
  Patch,
  Post,
  Query,
  UseGuards,
} from '@nestjs/common';
import {
  ApiTags,
  ApiOperation,
  ApiResponse,
  ApiBearerAuth,
  ApiParam,
  ApiBody,
} from '@nestjs/swagger';
import { ScansService } from './scans.service';
import { JwtAuthGuard } from '../auth/guards/jwt-auth.guard';
import { GetUser } from '../auth/decorators/get-user.decorator';

@ApiTags('Scans & Findings')
@ApiBearerAuth('JWT-auth')
@Controller('scans')
@UseGuards(JwtAuthGuard)
export class ScansController {
  constructor(private readonly scansService: ScansService) {}

  @Post(':repositoryId')
  @ApiOperation({ summary: 'Trigger a new asynchronous security scan for a repository' })
  @ApiParam({ name: 'repositoryId', description: 'Repository ID to scan' })
  @ApiResponse({ status: 201, description: 'Scan triggered and queued successfully' })
  @ApiResponse({ status: 404, description: 'Repository not found' })
  async triggerScan(
    @GetUser('id') userId: string,
    @Param('repositoryId') repositoryId: string,
  ) {
    return this.scansService.triggerScan(userId, repositoryId);
  }

  @Get('queue/metrics')
  @ApiOperation({ summary: 'Monitor real-time BullMQ background scan queue metrics' })
  @ApiResponse({ status: 200, description: 'Queue metrics (waiting, active, failed counts)' })
  async getQueueMetrics() {
    return this.scansService.getQueueMetrics();
  }

  @Get('recent')
  @ApiOperation({ summary: 'Get recent security scans across all repositories' })
  @ApiResponse({ status: 200, description: 'List of recent scans' })
  async getRecentScans(@GetUser('id') userId: string) {
    return this.scansService.getRecentScans(userId);
  }

  @Get('repository/:repositoryId/readiness-report')
  @ApiOperation({
    summary: 'Generate Pre-production Readiness Report from latest repository scan',
    description:
      'Returns deployment verdict (READY, READY_WITH_WARNINGS, BLOCKED), domain safety scores, and blocker/medium/low risk buckets.',
  })
  @ApiParam({ name: 'repositoryId', description: 'Repository ID' })
  @ApiResponse({ status: 200, description: 'Pre-production Readiness Report generated' })
  @ApiResponse({ status: 404, description: 'Repository or scan not found' })
  async getRepositoryReadinessReport(
    @GetUser('id') userId: string,
    @Param('repositoryId') repositoryId: string,
  ) {
    return this.scansService.getRepositoryReadinessReport(userId, repositoryId);
  }

  @Get(':scanId/readiness-report')
  @ApiOperation({
    summary: 'Generate Pre-production Readiness Report for a specific scan',
    description:
      'Evaluates Critical/High deployment blockers, Medium/Low risks, Project Safety Score breakdown, and Markdown summary.',
  })
  @ApiParam({ name: 'scanId', description: 'Scan ID' })
  @ApiResponse({ status: 200, description: 'Pre-production Readiness Report generated' })
  @ApiResponse({ status: 404, description: 'Scan not found' })
  async getReadinessReport(
    @GetUser('id') userId: string,
    @Param('scanId') scanId: string,
  ) {
    return this.scansService.getReadinessReport(userId, scanId);
  }

  @Get(':scanId')
  @ApiOperation({ summary: 'Get real-time scan status, Project Safety Score, and detected findings' })
  @ApiParam({ name: 'scanId', description: 'Scan ID' })
  @ApiResponse({ status: 200, description: 'Scan status and findings details' })
  @ApiResponse({ status: 404, description: 'Scan not found' })
  async getScanById(
    @GetUser('id') userId: string,
    @Param('scanId') scanId: string,
  ) {
    return this.scansService.getScanById(userId, scanId);
  }

  @Get('repository/:repositoryId')
  @ApiOperation({ summary: 'Get all past scan history for a specific repository' })
  @ApiParam({ name: 'repositoryId', description: 'Repository ID' })
  @ApiResponse({ status: 200, description: 'Repository scan history' })
  @ApiResponse({ status: 404, description: 'Repository not found' })
  async getScansByRepository(
    @GetUser('id') userId: string,
    @Param('repositoryId') repositoryId: string,
  ) {
    return this.scansService.getScansByRepository(userId, repositoryId);
  }

  @Patch('findings/:findingId/status')
  @ApiOperation({ summary: 'Update finding status (e.g. mark as RESOLVED or IGNORED)' })
  @ApiParam({ name: 'findingId', description: 'Finding ID' })
  @ApiBody({
    schema: {
      type: 'object',
      properties: {
        status: { type: 'string', enum: ['OPEN', 'RESOLVED', 'IGNORED'] },
      },
      required: ['status'],
    },
  })
  @ApiResponse({ status: 200, description: 'Finding status updated' })
  @ApiResponse({ status: 404, description: 'Finding not found' })
  async updateFindingStatus(
    @GetUser('id') userId: string,
    @Param('findingId') findingId: string,
    @Body('status') status: 'OPEN' | 'RESOLVED' | 'IGNORED',
  ) {
    return this.scansService.updateFindingStatus(userId, findingId, status);
  }

  @Post('findings/:findingId/ai-explain')
  @ApiOperation({ summary: 'Generate on-demand AI explanation and suggestions for a finding' })
  @ApiParam({ name: 'findingId', description: 'Finding ID' })
  @ApiResponse({ status: 200, description: 'AI explanation generated successfully' })
  @ApiResponse({ status: 404, description: 'Finding not found' })
  async explainFinding(
    @GetUser('id') userId: string,
    @Param('findingId') findingId: string,
  ) {
    return this.scansService.explainFindingOnDemand(userId, findingId);
  }

  @Post('repository/:repositoryId/rescan')
  @ApiOperation({ summary: 'Trigger fix verification and rescan for a repository' })
  @ApiParam({ name: 'repositoryId', description: 'Repository ID' })
  @ApiResponse({ status: 201, description: 'Rescan initiated' })
  @ApiResponse({ status: 404, description: 'Repository not found' })
  async rescanRepository(
    @GetUser('id') userId: string,
    @Param('repositoryId') repositoryId: string,
  ) {
    return this.scansService.rescanRepository(userId, repositoryId);
  }

  @Delete('repository/:repositoryId/history')
  @ApiOperation({ summary: 'Cleanup past scan history and findings for a repository' })
  @ApiParam({ name: 'repositoryId', description: 'Repository ID' })
  @ApiResponse({ status: 200, description: 'History cleaned up successfully' })
  @ApiResponse({ status: 404, description: 'Repository not found' })
  async cleanupRepositoryScanHistory(
    @GetUser('id') userId: string,
    @Param('repositoryId') repositoryId: string,
    @Query('days') days?: string,
  ) {
    return this.scansService.cleanupRepositoryScanHistory(
      userId,
      repositoryId,
      days ? parseInt(days, 10) : undefined,
    );
  }
}
