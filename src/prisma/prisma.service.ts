import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { PrismaPg } from '@prisma/adapter-pg';
import type { PoolConfig } from 'pg';
import { PrismaClient } from '../generated/prisma/client';

@Injectable()
export class PrismaService
  extends PrismaClient
  implements OnModuleInit, OnModuleDestroy
{
  private readonly logger = new Logger(PrismaService.name);

  constructor() {
    const isProduction = process.env.NODE_ENV === 'production';
    const maxPoolSize = Number.parseInt(process.env.DATABASE_POOL_MAX ?? '', 10);

    const poolConfig: PoolConfig = {
      connectionString: process.env.DATABASE_URL,
      max: Number.isFinite(maxPoolSize) && maxPoolSize > 0 ? maxPoolSize : isProduction ? 20 : 10,
      idleTimeoutMillis: 30000,
      connectionTimeoutMillis: 10000,
    };

    if (process.env.DATABASE_SSL === 'true') {
      poolConfig.ssl = {
        rejectUnauthorized: process.env.DATABASE_SSL_REJECT_UNAUTHORIZED !== 'false',
      };
    }

    const adapter = new PrismaPg(poolConfig);
    super({
      adapter,
      log: [
        { emit: 'event', level: 'query' },
        { emit: 'stdout', level: 'error' },
        { emit: 'stdout', level: 'warn' },
      ],
    });
  }

  async onModuleInit() {
    await this.$connect();

    // Database Performance Monitoring: Log slow queries (> 200ms)
    // @ts-expect-error Prisma event typing for query events
    this.$on('query', (e: { query: string; duration: number }) => {
      if (e.duration > 200) {
        this.logger.warn(`Slow DB Query detected (${e.duration}ms): ${e.query}`);
      }
    });
  }

  async onModuleDestroy() {
    await this.$disconnect();
  }
}
