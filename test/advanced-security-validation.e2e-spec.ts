import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication, ValidationPipe } from '@nestjs/common';
import request from 'supertest';
import cookieParser from 'cookie-parser';
import { AppModule } from '../src/app.module';

jest.setTimeout(30000);

describe('Advanced Security Validation (Critical Tests)', () => {
  let app: INestApplication;
  let userAToken: string;
  let userBToken: string;
  let userARepoId: string;
  let userARefreshToken: string;

  beforeAll(async () => {
    const moduleFixture: TestingModule = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    app = moduleFixture.createNestApplication();
    app.use(cookieParser());
    app.useGlobalPipes(
      new ValidationPipe({
        whitelist: true,
        transform: true,
      }),
    );
    await app.init();

    // ১. User A রেজিস্টার ও টোকেন সংগ্রহ
    const resA = await request(app.getHttpServer())
      .post('/auth/register')
      .send({
        email: `usera_${Date.now()}@test.com`,
        password: 'Password123!',
        name: 'User A',
      });
    userAToken = resA.body.accessToken;

    // User A এর Refresh Token সংগ্রহ
    const loginA = await request(app.getHttpServer())
      .post('/auth/login')
      .send({
        email: resA.body.user.email,
        password: 'Password123!',
      });
    const setCookie = loginA.headers['set-cookie'] || [];
    const cookieStr = Array.isArray(setCookie) ? setCookie.join(';') : String(setCookie);
    const match = cookieStr.match(/refreshToken=([^;]+)/);
    userARefreshToken = match ? match[1] : '';

    // ২. User B রেজিস্টার ও টোকেন সংগ্রহ
    const resB = await request(app.getHttpServer())
      .post('/auth/register')
      .send({
        email: `userb_${Date.now()}@test.com`,
        password: 'Password123!',
        name: 'User B',
      });
    userBToken = resB.body.accessToken;

    // ৩. User A একটি ডামি রিপোজিটরি ইমপোর্ট করবে
    const repoA = await request(app.getHttpServer())
      .post('/repositories/import')
      .set('Authorization', `Bearer ${userAToken}`)
      .send({
        githubId: `gh_${Date.now()}`,
        name: 'private-repo-a',
        fullName: 'usera/private-repo-a',
        url: 'https://github.com/usera/private-repo-a',
        private: true,
      });
    userARepoId = repoA.body.id;
  });

  // 🛡️ Test 1: Cross-User Data Access Prevention (IDOR)
  it('User B যেন User A-এর রিপোজিটরি ডাটা এক্সেস করতে না পারে (404/Isolated)', async () => {
    return request(app.getHttpServer())
      .get(`/repositories/${userARepoId}`)
      .set('Authorization', `Bearer ${userBToken}`)
      .expect(404); // User B cannot access User A repo
  });

  // 🛡️ Test 2: Cross-User Scan Prevention
  it('User B যেন User A-এর রিপোজিটরিতে স্ক্যান ট্রিগার করতে না পারে (404/Isolated)', async () => {
    return request(app.getHttpServer())
      .post(`/scans/${userARepoId}`)
      .set('Authorization', `Bearer ${userBToken}`)
      .expect(404);
  });

  // 🛡️ Test 3: Refresh Token Rotation & Reuse Detection
  it('একবার ব্যবহৃত রিফ্রেশ টোকেন দিয়ে রিফ্রেশ করলে নতুন টোকেন পাওয়া উচিত', async () => {
    if (!userARefreshToken) return;

    const res = await request(app.getHttpServer())
      .post('/auth/refresh')
      .set('Cookie', `refreshToken=${userARefreshToken}`)
      .expect(200);

    expect(res.body).toHaveProperty('accessToken');
    const newAccessToken = res.body.accessToken;
    expect(newAccessToken).toBeDefined();

    // একই পুরোনো রিফ্রেশ টোকেন পুনরায় ব্যবহার করার চেষ্টা (Reuse Attack)
    await request(app.getHttpServer())
      .post('/auth/refresh')
      .set('Cookie', `refreshToken=${userARefreshToken}`)
      .expect(403); // Reuse detection triggers 403 Forbidden
  });

  afterAll(async () => {
    await app.close();
  });
});
