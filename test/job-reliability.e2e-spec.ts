import { Test, TestingModule } from '@nestjs/testing';
import { Queue } from 'bullmq';
import { BadRequestException } from '@nestjs/common';
import { ScansService } from '../src/scans/scans.service';
import { PrismaService } from '../src/prisma/prisma.service';
import { AiService } from '../src/ai/ai.service';
import { EncryptionService } from '../src/common/encryption.service';
import { getQueueToken } from '@nestjs/bullmq';

describe('Background Job Reliability (Phase 3 Unit Test)', () => {
  let scansService: ScansService;
  let mockQueue: Partial<Queue>;
  let mockPrisma: any;

  beforeAll(async () => {
    mockQueue = {
      add: jest.fn().mockResolvedValue({ id: 'job_test' } as any),
      getWaitingCount: jest.fn().mockResolvedValue(1),
      getActiveCount: jest.fn().mockResolvedValue(2),
      getCompletedCount: jest.fn().mockResolvedValue(10),
      getFailedCount: jest.fn().mockResolvedValue(0),
      getDelayedCount: jest.fn().mockResolvedValue(0),
    };

    mockPrisma = {
      repository: {
        findFirst: jest.fn().mockResolvedValue({
          id: 'repo_1',
          userId: 'user_1',
          user: {
            githubConnection: { accessToken: 'token_enc' },
          },
        }),
      },
      scan: {
        count: jest.fn().mockResolvedValue(0),
        findFirst: jest.fn().mockResolvedValue(null),
        create: jest.fn().mockResolvedValue({
          id: 'scan_new',
          status: 'PENDING',
        }),
      },
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        ScansService,
        {
          provide: getQueueToken('scan-queue'),
          useValue: mockQueue,
        },
        {
          provide: PrismaService,
          useValue: mockPrisma,
        },
        {
          provide: AiService,
          useValue: { explainFinding: jest.fn() },
        },
        {
          provide: EncryptionService,
          useValue: { decrypt: jest.fn().mockReturnValue('token_plain') },
        },
      ],
    }).compile();

    scansService = module.get<ScansService>(ScansService);
  });

  // 1. Queue Monitoring Test
  it('Queue Monitoring: রিয়েল-টাইম কিউ মেট্রিক্স দিতে পারা উচিত', async () => {
    const metrics = await scansService.getQueueMetrics();
    expect(metrics.queueName).toBe('scan-queue');
    expect(metrics.counts.active).toBe(2);
    expect(metrics.counts.completed).toBe(10);
  });

  // 2. Concurrent scan limits per user
  it('Concurrent Limits: ইউজারের ২টি স্ক্যান রানিং থাকলে ৩য় স্ক্যানে BadRequestException দেওয়া উচিত', async () => {
    // Mock user having 2 active scans already
    jest.spyOn(mockPrisma.scan, 'count').mockResolvedValueOnce(2);

    await expect(scansService.triggerScan('user_1', 'repo_1')).rejects.toThrow(
      BadRequestException,
    );
  });

  // 3. Duplicate scan prevention
  it('Duplicate Scan Prevention: একই রেপোতে রানিং স্ক্যান থাকলে নতুন স্ক্যান তৈরি না করে আগেরটিই দেওয়া উচিত', async () => {
    jest.spyOn(mockPrisma.scan, 'count').mockResolvedValueOnce(0);
    jest.spyOn(mockPrisma.scan, 'findFirst').mockResolvedValueOnce({
      id: 'active_scan_1',
      status: 'RUNNING',
    });

    const res = await scansService.triggerScan('user_1', 'repo_1');
    expect(res.message).toContain('already in progress');
    expect(res.scan.id).toBe('active_scan_1');
  });
});
