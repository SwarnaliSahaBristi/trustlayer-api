import { Controller, Get, UseGuards } from '@nestjs/common';
import {
  ApiTags,
  ApiOperation,
  ApiResponse,
  ApiBearerAuth,
} from '@nestjs/swagger';
import { DashboardService } from './dashboard.service';
import { JwtAuthGuard } from '../auth/guards/jwt-auth.guard';
import { GetUser } from '../auth/decorators/get-user.decorator';

@ApiTags('Dashboard')
@ApiBearerAuth('JWT-auth')
@Controller('dashboard')
@UseGuards(JwtAuthGuard)
export class DashboardController {
  constructor(private readonly dashboardService: DashboardService) {}

  @Get('summary')
  @ApiOperation({
    summary: 'Get consolidated security dashboard summary metrics',
    description:
      'Aggregates total repositories, scan counts, risk score, findings by severity and status',
  })
  @ApiResponse({ status: 200, description: 'Dashboard summary metrics' })
  @ApiResponse({ status: 401, description: 'Unauthorized' })
  async getDashboardSummary(@GetUser('id') userId: string) {
    return this.dashboardService.getDashboardSummary(userId);
  }
}
