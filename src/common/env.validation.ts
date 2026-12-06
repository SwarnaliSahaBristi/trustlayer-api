/**
 * Validates required environment variables at startup.
 * In production mode (NODE_ENV === 'production'), missing or weak critical secrets fail fast.
 */
export function validateEnv(config: Record<string, unknown>): Record<string, unknown> {
  const nodeEnv = typeof config.NODE_ENV === 'string' ? config.NODE_ENV : 'development';

  if (nodeEnv === 'production') {
    const requiredKeys = [
      'DATABASE_URL',
      'JWT_ACCESS_SECRET',
      'JWT_REFRESH_SECRET',
      'ENCRYPTION_KEY',
      'REDIS_HOST',
    ];

    const missing = requiredKeys.filter((key) => {
      const val = config[key];
      return typeof val !== 'string' || val.trim().length === 0;
    });

    if (missing.length > 0) {
      throw new Error(
        `Missing required production environment variables: ${missing.join(', ')}`,
      );
    }

    const accessSecret = String(config.JWT_ACCESS_SECRET);
    const refreshSecret = String(config.JWT_REFRESH_SECRET);
    const encryptionKey = String(config.ENCRYPTION_KEY);

    if (accessSecret.length < 32 || refreshSecret.length < 32) {
      throw new Error(
        'Production JWT_ACCESS_SECRET and JWT_REFRESH_SECRET must each be at least 32 characters.',
      );
    }

    if (encryptionKey.length < 32) {
      throw new Error('Production ENCRYPTION_KEY must be at least 32 characters.');
    }
  }

  return config;
}
