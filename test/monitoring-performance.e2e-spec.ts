import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication } from '@nestjs/common';
import request from 'supertest';
import { HealthController } from '../src/health/health.controller';
import { PrismaService } from '../src/prisma/prisma.service';
import { AlertingService } from '../src/common/alerting.service';

describe('Monitoring, APM & Performance (E2E)', () => {
  let app: INestApplication;
  let mockPrisma: any;

  beforeAll(async () => {
    mockPrisma = {
      $queryRaw: jest.fn().mockResolvedValue([{ 1: 1 }]),
    };

    const moduleFixture: TestingModule = await Test.createTestingModule({
      controllers: [HealthController],
      providers: [
        {
          provide: PrismaService,
          useValue: mockPrisma,
        },
        AlertingService,
      ],
    }).compile();

    app = moduleFixture.createNestApplication();
    await app.init();
  });

  afterAll(async () => {
    await app.close();
  });

  it('GET /health/metrics - রিয়েল-টাইম APM সিস্টেম মেট্রিক্স (CPU, Memory) রিটার্ন করা উচিত', async () => {
    const res = await request(app.getHttpServer()).get('/health/metrics').expect(200);

    expect(res.body.success).toBe(true);
    expect(res.body.memory).toHaveProperty('rssMb');
    expect(res.body.memory).toHaveProperty('heapUsedMb');
    expect(res.body.cpu).toHaveProperty('userMicroseconds');
    expect(typeof res.body.uptimeSeconds).toBe('number');
  });

  it('AlertingService - প্রোডাকশন অ্যালার্ট সঠিকভাবে হ্যান্ডেল করা উচিত', async () => {
    const alertingService = app.get<AlertingService>(AlertingService);
    const result = await alertingService.sendAlert({
      level: 'warning',
      title: 'High Memory Spike',
      message: 'Node.js heap exceeded threshold',
    });

    expect(result).toBe(true);
  });

  it('Load & Performance Benchmark: একাধিক কনকারেন্ট রিকোয়েস্টে সার্ভার স্ট্যাবল থাকা উচিত', async () => {
    const requests = Array.from({ length: 25 }).map(() =>
      request(app.getHttpServer()).get('/health/metrics'),
    );

    const responses = await Promise.all(requests);
    responses.forEach((res) => {
      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
    });
  });
});
