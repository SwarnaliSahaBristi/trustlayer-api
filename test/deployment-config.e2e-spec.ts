import { validateEnv } from '../src/common/env.validation';

describe('Production Environment Validation (Unit Test)', () => {
  it('development বা test মোডে অপশনাল এনভায়রনমেন্ট ছাড়াও সফলভাবে পাস করা উচিত', () => {
    const config = { NODE_ENV: 'test' };
    expect(validateEnv(config)).toEqual(config);
  });

  it('production মোডে প্রয়োজনীয় সিক্রেট মিসিং থাকলে এরর থ্রো করা উচিত', () => {
    expect(() =>
      validateEnv({
        NODE_ENV: 'production',
        DATABASE_URL: 'postgresql://user:pass@localhost:5432/db',
      }),
    ).toThrow(/Missing required production environment variables/);
  });

  it('production মোডে ৩২ ক্যারেক্টারের কম JWT বা Encryption key দিলে এরর থ্রো করা উচিত', () => {
    expect(() =>
      validateEnv({
        NODE_ENV: 'production',
        DATABASE_URL: 'postgresql://user:pass@localhost:5432/db',
        JWT_ACCESS_SECRET: 'short-secret',
        JWT_REFRESH_SECRET: 'b'.repeat(32),
        ENCRYPTION_KEY: 'c'.repeat(32),
        REDIS_HOST: 'redis',
      }),
    ).toThrow(/at least 32 characters/);
  });

  it('production মোডে সব ভ্যালিড ও শক্তিশালী সিক্রেট থাকলে পাস করা উচিত', () => {
    const validProd = {
      NODE_ENV: 'production',
      DATABASE_URL: 'postgresql://user:pass@localhost:5432/db',
      JWT_ACCESS_SECRET: 'a'.repeat(32),
      JWT_REFRESH_SECRET: 'b'.repeat(32),
      ENCRYPTION_KEY: 'c'.repeat(32),
      REDIS_HOST: 'redis',
    };

    expect(validateEnv(validProd)).toEqual(validProd);
  });
});
