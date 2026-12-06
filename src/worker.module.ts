import { Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { BullModule } from '@nestjs/bullmq';
import { PrismaModule } from './prisma/prisma.module';
import { AiModule } from './ai/ai.module';
import { ScansService } from './scans/scans.service';
import { ScanProcessor } from './scans/scan.processor';
import { EncryptionService } from './common/encryption.service';
import { validateEnv } from './common/env.validation';

/**
 * Dedicated headless WorkerModule for background BullMQ scan processing.
 * Runs independently of HTTP controllers so API & Worker containers scale separately.
 */
@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      validate: validateEnv,
    }),
    BullModule.forRootAsync({
      inject: [ConfigService],
      useFactory: (config: ConfigService) => ({
        connection: {
          host: config.get<string>('REDIS_HOST', 'localhost'),
          port: config.get<number>('REDIS_PORT', 6379),
          password: config.get<string>('REDIS_PASSWORD') || undefined,
          tls: config.get<string>('REDIS_TLS') === 'true' ? {} : undefined,
          maxRetriesPerRequest: null,
          enableReadyCheck: false,
          retryStrategy: (times: number) => Math.min(times * 1000, 15000),
        },
      }),
    }),
    BullModule.registerQueue({
      name: 'scan-queue',
    }),
    PrismaModule,
    AiModule,
  ],
  providers: [ScansService, EncryptionService, ScanProcessor],
})
export class WorkerModule {}
