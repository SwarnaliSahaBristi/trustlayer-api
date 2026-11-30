import {
  Injectable,
  NestInterceptor,
  ExecutionContext,
  CallHandler,
  Logger,
} from '@nestjs/common';
import { Observable } from 'rxjs';
import { tap } from 'rxjs/operators';
import { Request, Response } from 'express';

@Injectable()
export class LoggingInterceptor implements NestInterceptor {
  private readonly logger = new Logger('HTTP');

  // 🛡️ Sensitive keys to sanitize from log output
  private static readonly SENSITIVE_KEYS = [
    'password',
    'token',
    'accesstoken',
    'refreshtoken',
    'secret',
    'authorization',
    'client_secret',
    'api_key',
    'apikey',
  ];

  intercept(context: ExecutionContext, next: CallHandler): Observable<any> {
    const ctx = context.switchToHttp();
    const req = ctx.getRequest<Request>();
    const res = ctx.getResponse<Response>();

    const { method, originalUrl } = req;
    const userAgent = req.get('user-agent') || '';
    const now = Date.now();

    // Sanitize any query params if logged
    const sanitizedUrl = this.sanitizeUrl(originalUrl);

    return next.handle().pipe(
      tap(() => {
        const statusCode = res.statusCode;
        const delay = Date.now() - now;
        this.logger.log(
          `${method} ${sanitizedUrl} ${statusCode} - ${delay}ms [${userAgent}]`,
        );
      }),
    );
  }

  private sanitizeUrl(url: string): string {
    return url.replace(/([?&](?:code|token|secret|password)=)[^&]+/gi, '$1***REDACTED***');
  }
}
