import {
  ExceptionFilter,
  Catch,
  ArgumentsHost,
  HttpException,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import { Request, Response } from 'express';
import { AlertingService } from '../alerting.service';

@Catch()
export class HttpExceptionFilter implements ExceptionFilter {
  private readonly logger = new Logger(HttpExceptionFilter.name);
  private readonly alertingService = new AlertingService();

  catch(exception: unknown, host: ArgumentsHost) {
    const ctx = host.switchToHttp();
    const response = ctx.getResponse<Response>();
    const request = ctx.getRequest<Request>();

    let status = HttpStatus.INTERNAL_SERVER_ERROR;
    let message: string | object = 'Internal server error';

    if (exception instanceof HttpException) {
      status = exception.getStatus();
      const res = exception.getResponse();
      message = typeof res === 'object' && res !== null && 'message' in res ? (res as { message: unknown }).message as string : (res as string);
    } else if (exception instanceof Error) {
      this.logger.error(`Unhandled Exception: ${exception.message}`, exception.stack);
      
      // 🚨 Trigger Sentry / Production Alert for Unhandled 500 errors
      void this.alertingService.sendAlert({
        level: 'critical',
        title: 'Unhandled Server Exception (500)',
        message: exception.message,
        metadata: {
          path: request.url,
          method: request.method,
          stack: exception.stack?.split('\n').slice(0, 3).join(' | '),
        },
      });
    }

    response.status(status).json({
      success: false,
      statusCode: status,
      error: Array.isArray(message) ? message[0] : message,
      timestamp: new Date().toISOString(),
      path: request.url,
    });
  }
}