import { Injectable, Logger } from '@nestjs/common';

export interface AlertPayload {
  level: 'info' | 'warning' | 'critical';
  title: string;
  message: string;
  metadata?: Record<string, unknown>;
}

@Injectable()
export class AlertingService {
  private readonly logger = new Logger(AlertingService.name);

  /**
   * Dispatches production alert to external webhooks (Slack, Discord, PagerDuty) if configured,
   * or records structured alert log.
   */
  async sendAlert(payload: AlertPayload): Promise<boolean> {
    const webhookUrl = process.env.ALERT_WEBHOOK_URL;
    const alertData = {
      timestamp: new Date().toISOString(),
      environment: process.env.NODE_ENV ?? 'development',
      ...payload,
    };

    if (payload.level === 'critical') {
      this.logger.error(`🚨 [CRITICAL ALERT] ${payload.title}: ${payload.message}`, JSON.stringify(payload.metadata));
    } else if (payload.level === 'warning') {
      this.logger.warn(`⚠️ [WARNING ALERT] ${payload.title}: ${payload.message}`, JSON.stringify(payload.metadata));
    } else {
      this.logger.log(`ℹ️ [INFO ALERT] ${payload.title}: ${payload.message}`);
    }

    if (webhookUrl) {
      try {
        await fetch(webhookUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            text: `[${payload.level.toUpperCase()}] ${payload.title}\n${payload.message}`,
            details: alertData,
          }),
        });
        return true;
      } catch (err: unknown) {
        const errorMsg = err instanceof Error ? err.message : String(err);
        this.logger.error(`Failed to forward alert to webhook: ${errorMsg}`);
        return false;
      }
    }

    return true;
  }
}
