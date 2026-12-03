import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { getQueueToken } from '@nestjs/bullmq';
import request from 'supertest';
import { SecurityEngine } from '../src/scans/security.engine';
import { calculateProjectSafetyScore } from '../src/scans/security-scoring.util';
import { AiService } from '../src/ai/ai.service';
import { ScansController } from '../src/scans/scans.controller';
import { ScansService } from '../src/scans/scans.service';
import { PrismaService } from '../src/prisma/prisma.service';
import { EncryptionService } from '../src/common/encryption.service';
import { JwtAuthGuard } from '../src/auth/guards/jwt-auth.guard';

interface MockExecutionContext {
  switchToHttp(): {
    getRequest(): { user?: { id: string } };
  };
}

describe('TrustLayer Core Differentiators (Safety Score, Senior AI & Readiness Report)', () => {
  let app: INestApplication;
  let aiService: AiService;

  const mockScanFindings = [
    {
      id: 'f_auth_1',
      title: 'Auth Audit - Hardcoded JWT Signing Secret',
      description: 'Hardcoded JWT secret detected.',
      severity: 'CRITICAL',
      status: 'OPEN',
      filePath: 'src/auth/auth.module.ts',
      lineNumber: 12,
      codeSnippet: "JwtModule.register({ secret: 'super-secret-literal' })",
      createdAt: new Date(),
    },
    {
      id: 'f_api_1',
      title: 'OWASP A05 - Permissive CORS Wildcard',
      description: 'Wildcard CORS origin enabled.',
      severity: 'MEDIUM',
      status: 'OPEN',
      filePath: 'src/main.ts',
      lineNumber: 20,
      codeSnippet: "app.enableCors({ origin: '*' })",
      createdAt: new Date(),
    },
    {
      id: 'f_db_resolved',
      title: 'OWASP A03 - SQL Injection Vulnerability',
      description: 'Unsafe raw SQL query.',
      severity: 'CRITICAL',
      status: 'RESOLVED',
      filePath: 'src/users/users.service.ts',
      lineNumber: 45,
      codeSnippet: 'this.prisma.$queryRawUnsafe(query)',
      createdAt: new Date(),
    },
  ];

  const mockPrisma = {
    scan: {
      findFirst: jest.fn(),
    },
    repository: {
      findFirst: jest.fn(),
    },
  };

  beforeAll(async () => {
    const moduleFixture: TestingModule = await Test.createTestingModule({
      controllers: [ScansController],
      providers: [
        ScansService,
        AiService,
        {
          provide: ConfigService,
          useValue: { get: jest.fn().mockReturnValue(undefined) },
        },
        {
          provide: getQueueToken('scan-queue'),
          useValue: { add: jest.fn(), getWaitingCount: jest.fn(), getActiveCount: jest.fn(), getCompletedCount: jest.fn(), getFailedCount: jest.fn(), getDelayedCount: jest.fn() },
        },
        {
          provide: PrismaService,
          useValue: mockPrisma,
        },
        {
          provide: EncryptionService,
          useValue: { decrypt: jest.fn() },
        },
      ],
    })
      .overrideGuard(JwtAuthGuard)
      .useValue({
        canActivate: (ctx: MockExecutionContext) => {
          ctx.switchToHttp().getRequest().user = { id: 'user_diff_1' };
          return true;
        },
      })
      .compile();

    app = moduleFixture.createNestApplication();
    await app.init();
    aiService = moduleFixture.get<AiService>(AiService);
  });

  afterAll(async () => {
    await app.close();
  });

  it('SecurityEngine: NestJS/Node/React-specific Auth, API, এবং Database অডিট রুলগুলো শনাক্ত করা উচিত', async () => {
    const virtualRepo: Record<string, string> = {
      'src/auth/auth.module.ts': "JwtModule.register({ secret: 'hardcoded-12345' })",
      'src/orders/orders.controller.ts': "@Controller('orders')\nexport class OrdersController {\n  @Post()\n  create() { return 'ok'; }\n}",
      'src/users/users.service.ts': 'await this.prisma.user.update({ data: req.body });',
      'frontend/AuthContext.tsx': "localStorage.setItem('accessToken', res.token);",
      'src/main.ts': 'const app = await NestFactory.create(AppModule);\nawait app.listen(3000);',
    };

    const files = Object.keys(virtualRepo).map((path) => ({ path, sha: 'sha1' }));
    const findings = await SecurityEngine.analyzeRepository(files, async (p) => virtualRepo[p] ?? null);

    const titles = findings.map((f) => f.title);
    expect(titles.some((t) => t.includes('Hardcoded JWT Signing Secret'))).toBe(true);
    expect(titles.some((t) => t.includes('Missing @UseGuards Protection'))).toBe(true);
    expect(titles.some((t) => t.includes('Mass Assignment'))).toBe(true);
    expect(titles.some((t) => t.includes('JWT Token Stored in Browser Storage'))).toBe(true);
    expect(titles.some((t) => t.includes('Missing Helmet Security Headers'))).toBe(true);

    // Ensure Auth & DB domains are tagged properly
    const jwtFinding = findings.find((f) => f.ruleId === 'AUTH-001');
    const dbFinding = findings.find((f) => f.ruleId === 'DB-002');
    expect(jwtFinding?.domain).toBe('AUTHENTICATION');
    expect(dbFinding?.domain).toBe('DATABASE');
  });

  it('SecurityEngine: সঠিকভাবে @UseGuards ব্যবহৃত কন্ট্রোলারে False Positive না দেওয়া উচিত', async () => {
    const cleanController = `
      @UseGuards(JwtAuthGuard)
      @Controller('projects')
      export class ProjectsController {
        @Post()
        create() { return 'safe'; }
      }
    `;
    const findings = await SecurityEngine.analyzeRepository(
      [{ path: 'src/projects/projects.controller.ts', sha: 'sha_clean' }],
      async () => cleanController,
    );

    expect(findings.some((f) => f.ruleId === 'AUTH-004')).toBe(false);
  });

  it('Project Safety Score: Auth, API, Database আলাদা স্কোর হিসাব করা উচিত এবং RESOLVED ইস্যু বাদ দেওয়া উচিত', () => {
    const scoreReport = calculateProjectSafetyScore(mockScanFindings);

    // Auth has 1 OPEN CRITICAL -> 100 - 35 = 65
    expect(scoreReport.domains.authentication.score).toBe(65);
    expect(scoreReport.domains.authentication.status).toBe('AT_RISK');

    // API has 1 OPEN MEDIUM -> 100 - 10 = 90
    expect(scoreReport.domains.apiSecurity.score).toBe(90);

    // Database finding is RESOLVED -> score must stay 100
    expect(scoreReport.domains.database.score).toBe(100);
    expect(scoreReport.domains.database.status).toBe('SAFE');

    expect(scoreReport.overallSafetyScore).toBeLessThan(85);
  });

  it('Explain Like a Senior Developer: Why, Exploit, Before/After Fix এবং Key Takeaway রিটার্ন করা উচিত', async () => {
    const result = await aiService.explainFinding({
      title: 'Auth Audit - Mutation Endpoint Missing @UseGuards Protection',
      description: 'Route missing guard',
      severity: 'HIGH',
      filePath: 'src/orders/orders.controller.ts',
      lineNumber: 5,
      codeSnippet: '@Post() create()',
    });

    expect(result.seniorBreakdown.whyItHappened.length).toBeGreaterThan(20);
    expect(result.seniorBreakdown.howToExploit.length).toBeGreaterThan(20);
    expect(result.seniorBreakdown.beforeCode).toContain('@Post');
    expect(result.seniorBreakdown.afterCode).toContain('JwtAuthGuard');
    expect(result.seniorBreakdown.learningTakeaway.length).toBeGreaterThan(15);
  });

  it('GET /scans/:scanId/readiness-report - BLOCKED verdict এবং Blocker/Medium/Low buckets রিটার্ন করা উচিত', async () => {
    mockPrisma.scan.findFirst.mockResolvedValueOnce({
      id: 'scan_blocked_1',
      status: 'COMPLETED',
      repository: { id: 'repo_1', name: 'api', fullName: 'org/api' },
      findings: mockScanFindings,
    });

    const res = await request(app.getHttpServer())
      .get('/scans/scan_blocked_1/readiness-report')
      .expect(200);

    expect(res.body.verdict).toBe('BLOCKED');
    expect(res.body.readyForProduction).toBe(false);
    expect(res.body.buckets.mustFixBeforeDeploy).toHaveLength(1);
    expect(res.body.buckets.mediumRisk).toHaveLength(1);
    expect(res.body.stats.resolvedCount).toBe(1);
    expect(res.body.safetyScore.domains.authentication.score).toBe(65);
    expect(res.body.markdownReport).toContain('TrustLayer Pre-production Readiness Report');
  });

  it('GET /scans/repository/:repositoryId/readiness-report - শুধু Medium রিস্ক থাকলে READY_WITH_WARNINGS রিটার্ন করা উচিত', async () => {
    mockPrisma.repository.findFirst.mockResolvedValueOnce({
      id: 'repo_warn_1',
      name: 'web',
      fullName: 'org/web',
    });
    mockPrisma.scan.findFirst.mockResolvedValueOnce({
      id: 'scan_warn_1',
      status: 'COMPLETED',
      findings: [mockScanFindings[1]], // Only MEDIUM CORS finding
    });

    const res = await request(app.getHttpServer())
      .get('/scans/repository/repo_warn_1/readiness-report')
      .expect(200);

    expect(res.body.verdict).toBe('READY_WITH_WARNINGS');
    expect(res.body.readyForProduction).toBe(true);
    expect(res.body.buckets.mustFixBeforeDeploy).toHaveLength(0);
    expect(res.body.buckets.mediumRisk).toHaveLength(1);
  });
});
