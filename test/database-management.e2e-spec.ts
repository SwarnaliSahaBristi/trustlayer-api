import { Test, TestingModule } from '@nestjs/testing';
import { INestApplication, ValidationPipe } from '@nestjs/common';
import request from 'supertest';
import cookieParser from 'cookie-parser';
import { AppModule } from '../src/app.module';

jest.setTimeout(30000);

describe('Database & Data Management (Phase 4 Tests)', () => {
  let app: INestApplication;
  let testUserToken: string;
  let testRepoId: string;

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

    // ১. টেস্ট ইউজার তৈরি
    const res = await request(app.getHttpServer())
      .post('/auth/register')
      .send({
        email: `db_mgmt_${Date.now()}@test.com`,
        password: 'Password123!',
        name: 'DB Tester',
      });
    testUserToken = res.body.accessToken;

    // ২. টেস্ট রেপো ইম্পোর্ট
    const repoRes = await request(app.getHttpServer())
      .post('/repositories/import')
      .set('Authorization', `Bearer ${testUserToken}`)
      .send({
        githubId: `db_gh_${Date.now()}`,
        name: 'data-mgmt-repo',
        fullName: 'tester/data-mgmt-repo',
        url: 'https://github.com/tester/data-mgmt-repo',
        private: false,
      });
    testRepoId = repoRes.body.id;
  });

  // 1. Scan History Cleanup & Retention
  it('DELETE /scans/repository/:id/history - স্ক্যান হিস্ট্রি ক্লিনআপ সফল হওয়া উচিত', async () => {
    return request(app.getHttpServer())
      .delete(`/scans/repository/${testRepoId}/history`)
      .set('Authorization', `Bearer ${testUserToken}`)
      .expect(200)
      .expect((res) => {
        expect(res.body).toHaveProperty('deletedCount');
        expect(res.body.message).toContain('Cleaned up');
      });
  });

  // 2. User Account Deletion (GDPR Cascade Delete)
  it('DELETE /auth/account - ইউজার অ্যাকাউন্ট ও সমস্ত ডেটা পার্মানেন্টলি ডিলিট হওয়া উচিত', async () => {
    const delRes = await request(app.getHttpServer())
      .delete('/auth/account')
      .set('Authorization', `Bearer ${testUserToken}`)
      .expect(200);

    expect(delRes.body.message).toContain('deleted permanently');

    // অ্যাকাউন্ট ডিলিট হওয়ার পর একই টোকেন দিয়ে প্রোফাইল দেখতে গেলে 401 Unauthorized হওয়া উচিত
    await request(app.getHttpServer())
      .get('/auth/me')
      .set('Authorization', `Bearer ${testUserToken}`)
      .expect(401);
  });

  afterAll(async () => {
    await app.close();
  });
});
