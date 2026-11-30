import {
  Controller,
  Get,
  Query,
  Req,
  Res,
  BadRequestException,
  UnauthorizedException,
  UseGuards,
  Post,
} from '@nestjs/common';
import { Request, Response } from 'express';
import { randomBytes, timingSafeEqual } from 'crypto';
import {
  ApiTags,
  ApiOperation,
  ApiResponse,
  ApiBearerAuth,
  ApiQuery,
} from '@nestjs/swagger';
import { GithubService } from './github.service';
import { JwtAuthGuard } from '../auth/guards/jwt-auth.guard';
import { GetUser } from '../auth/decorators/get-user.decorator';

const isProduction = process.env.NODE_ENV === 'production';
const STATE_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: isProduction,
  sameSite: (isProduction ? 'none' : 'lax') as 'none' | 'lax',
  maxAge: 10 * 60 * 1000, // 10 minutes
  path: '/',
};

@ApiTags('GitHub Integration')
@Controller('github')
export class GithubController {
  constructor(private readonly githubService: GithubService) {}

  @Get('connect')
  @UseGuards(JwtAuthGuard)
  @ApiBearerAuth('JWT-auth')
  @ApiOperation({ summary: 'Initiate GitHub OAuth connect flow' })
  @ApiResponse({ status: 302, description: 'Redirects to GitHub authorization page' })
  @ApiResponse({ status: 401, description: 'Unauthorized' })
  connect(@GetUser('id') userId: string, @Res() res: Response) {
    const state = randomBytes(32).toString('hex');

    res.cookie('github_oauth_state', state, STATE_COOKIE_OPTIONS);
    res.cookie('github_oauth_user_id', userId, STATE_COOKIE_OPTIONS);

    return res.redirect(this.githubService.getAuthorizationUrl(state));
  }

  @Get('callback')
  @ApiOperation({ summary: 'Handle GitHub OAuth callback and exchange token' })
  @ApiQuery({ name: 'code', required: false, description: 'OAuth exchange code' })
  @ApiQuery({ name: 'state', required: false, description: 'CSRF state token' })
  @ApiQuery({ name: 'error', required: false, description: 'OAuth error if any' })
  @ApiResponse({ status: 200, description: 'GitHub successfully connected' })
  @ApiResponse({ status: 400, description: 'Invalid callback parameters or state' })
  @ApiResponse({ status: 401, description: 'OAuth state mismatch' })
  async callback(
    @Query('code') code: string,
    @Query('state') state: string,
    @Query('error') error: string,
    @Req() req: Request,
    @Res() res: Response,
  ) {
    const savedState = req.cookies?.github_oauth_state;
    const targetUserId = req.cookies?.github_oauth_user_id;

    // Clear state cookies immediately
    res.clearCookie('github_oauth_state', STATE_COOKIE_OPTIONS);
    res.clearCookie('github_oauth_user_id', STATE_COOKIE_OPTIONS);

    if (error) {
      throw new BadRequestException(
        'GitHub authorization was cancelled or denied',
      );
    }

    if (!code || !state || !savedState || !targetUserId) {
      throw new BadRequestException(
        'Missing GitHub authorization parameters or session expired. Please connect again.',
      );
    }

    const received = Buffer.from(state);
    const saved = Buffer.from(savedState);

    if (
      received.length !== saved.length ||
      !timingSafeEqual(received, saved)
    ) {
      throw new UnauthorizedException('Invalid OAuth state');
    }

    // 1. Exchange code for access token (server-side only)
    const accessToken = await this.githubService.exchangeCode(code);

    // 2. Fetch authenticated GitHub profile
    const githubUser = await this.githubService.getGithubUser(accessToken);

    // 3. Encrypt and save connection in database
    const connectionResult = await this.githubService.saveGitHubConnection(
      targetUserId,
      githubUser,
      accessToken,
    );

    const frontendUrl =
      process.env.FRONTEND_URL || 'http://localhost:5173/dashboard';
    return res.redirect(`${frontendUrl}?github_connected=true`);
  }

  @Get('status')
  @UseGuards(JwtAuthGuard)
  @ApiBearerAuth('JWT-auth')
  @ApiOperation({ summary: 'Check GitHub connection status for current user' })
  @ApiResponse({ status: 200, description: 'Current GitHub connection status' })
  async getConnectionStatus(@GetUser('id') userId: string) {
    return this.githubService.getConnectionStatus(userId);
  }

  @Post('disconnect')
  @UseGuards(JwtAuthGuard)
  @ApiBearerAuth('JWT-auth')
  @ApiOperation({ summary: 'Disconnect connected GitHub account' })
  @ApiResponse({ status: 200, description: 'GitHub disconnected successfully' })
  async disconnect(@GetUser('id') userId: string) {
    return this.githubService.disconnect(userId);
  }
}
