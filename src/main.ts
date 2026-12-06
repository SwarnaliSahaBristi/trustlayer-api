import 'dotenv/config';
import { NestFactory } from '@nestjs/core';
import { ValidationPipe, VersioningType } from '@nestjs/common';
import { NestExpressApplication } from '@nestjs/platform-express';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import { AppModule } from './app.module';
import { HttpExceptionFilter } from './common/filters/http-exception.filter';
import { LoggingInterceptor } from './common/interceptors/logging.interceptor';

async function bootstrap() {
  const app = await NestFactory.create<NestExpressApplication>(AppModule);

  // Trust reverse proxy headers (X-Forwarded-For / X-Forwarded-Proto) behind HTTPS load balancers
  app.set('trust proxy', 1);

  // 🛡️ 1. Helmet: Secure HTTP Response Headers (HSTS, XSS, Sniffing, Clickjacking protection)
  app.use(
    helmet({
      contentSecurityPolicy: process.env.NODE_ENV === 'production' ? undefined : false,
      crossOriginEmbedderPolicy: false,
    }),
  );

  // 🍪 2. Cookie Parser
  app.use(cookieParser());

  // 📌 API Global Prefix & Versioning (/api/v1/...)
  app.setGlobalPrefix('api');
  app.enableVersioning({
    type: VersioningType.URI,
    defaultVersion: '1',
  });

  // 🌐 3. Strict CORS Configuration
  const allowedOrigins = process.env.ALLOWED_ORIGINS
    ? process.env.ALLOWED_ORIGINS.split(',').map((o) => o.trim())
    : [
      'http://localhost:3000',
      'http://localhost:3001',
      'http://localhost:5173',
    ];

  app.enableCors({
    origin: (origin: string | undefined, callback: (err: Error | null, allow?: boolean) => void) => {
      // Allow requests with no origin (like mobile apps, curl, Postman, or server-to-server)
      if (!origin || allowedOrigins.includes(origin) || process.env.NODE_ENV !== 'production') {
        callback(null, true);
      } else {
        callback(new Error('Blocked by CORS security policy'));
      }
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'Accept'],
  });

  // 🔍 4. Strict Input Validation & Data Sanitization
  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true, // Strips away any extra unknown malicious fields
      forbidNonWhitelisted: true, // Throws 400 Bad Request if unexpected properties are sent
      transform: true, // Automatically transforms payloads to DTO instances
    }),
  );

  // 📖 5. Swagger / OpenAPI Documentation Configuration
  const swaggerConfig = new DocumentBuilder()
    .setTitle('TrustLayer AI API')
    .setDescription(
      'Enterprise-grade Security & Vulnerability Scanning Platform API Documentation',
    )
    .setVersion('1.0')
    .addBearerAuth(
      {
        type: 'http',
        scheme: 'bearer',
        bearerFormat: 'JWT',
        name: 'JWT',
        description: 'Enter your JWT Access Token',
        in: 'header',
      },
      'JWT-auth',
    )
    .build();

  const document = SwaggerModule.createDocument(app, swaggerConfig);
  SwaggerModule.setup('api/docs', app, document, {
    swaggerOptions: {
      persistAuthorization: true,
    },
  });

  // 🛡️ Global Exception Filter (Consistent Error Responses)
  app.useGlobalFilters(new HttpExceptionFilter());

  // 📊 Structured Request & Performance Logging
  app.useGlobalInterceptors(new LoggingInterceptor());

  // 🛑 Graceful Shutdown Hooks (Allows BullMQ workers to finish active jobs on SIGTERM/SIGINT)
  app.enableShutdownHooks();

  const port = process.env.PORT ?? 3000;
  await app.listen(port);
}
bootstrap();
