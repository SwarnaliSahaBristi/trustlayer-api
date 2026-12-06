import { Module, Provider } from '@nestjs/common';
import { BullModule } from '@nestjs/bullmq';
import { ScansController } from './scans.controller';
import { ScansService } from './scans.service';
import { AiModule } from '../ai/ai.module';
import { EncryptionService } from '../common/encryption.service';
import { ScanProcessor } from './scan.processor';

const scanProviders: Provider[] = [ScansService, EncryptionService];
if (process.env.DISABLE_EMBEDDED_WORKER !== 'true') {
  scanProviders.push(ScanProcessor);
}

@Module({
  imports: [
    BullModule.registerQueue({
      name: 'scan-queue',
    }),
    AiModule,
  ],
  controllers: [ScansController],
  providers: scanProviders,
  exports: [ScansService],
})
export class ScansModule {}
