import 'dotenv/config';
import { Logger } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { WorkerModule } from './worker.module';

async function bootstrapWorker(): Promise<void> {
  const logger = new Logger('TrustLayerWorker');
  const app = await NestFactory.createApplicationContext(WorkerModule);

  // Allow BullMQ worker to finish active scan jobs cleanly on SIGTERM / SIGINT
  app.enableShutdownHooks();
  logger.log('TrustLayer BullMQ background scan worker is running and listening on scan-queue');
}

void bootstrapWorker();
