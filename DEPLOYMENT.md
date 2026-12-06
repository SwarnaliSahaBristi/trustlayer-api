# TrustLayer AI API — Production Deployment & DevOps Guide

## 1. Local / Self-Hosted Docker Stack (API + Redis + Worker + PostgreSQL)

1. Copy `.env.example` to `.env` and fill in strong secrets (`openssl rand -hex 32` for `JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`, and `ENCRYPTION_KEY`).
2. Start all services:
   ```bash
   docker compose up -d --build
   ```
3. Run database schema migrations on the running database:
   ```bash
   docker compose exec api npx prisma migrate deploy --schema=prisma/schema.prisma
   ```
4. Verify health & APM metrics:
   - Health: `GET http://localhost:3000/api/v1/health`
   - Metrics: `GET http://localhost:3000/api/v1/health/metrics`

> Notice `api` sets `DISABLE_EMBEDDED_WORKER=true` while `worker` runs `node dist/worker.js` independently so HTTP latency never blocks background repository scans.

---

## 2. Cloud Production Deployment (Render / Railway / Fly.io)

- **API Service:** Build via `Dockerfile` (`CMD ["node", "dist/main.js"]`).
  - Set `DISABLE_EMBEDDED_WORKER=true` if deploying a separate Worker service.
  - Health Check Path: `/api/v1/health`
- **Worker Service:** Same Docker image with Start Command `node dist/worker.js`.
- **Database:** Neon PostgreSQL (`sslmode=require`, connection pool configured in `PrismaService` via `DATABASE_POOL_MAX`).
- **Queue:** Upstash Redis (`REDIS_TLS=true`).
- **Required Env Vars:** Verified automatically at boot by `src/common/env.validation.ts`.

---

## 3. Custom Domain & HTTPS Configuration

1. Point an `A` or `CNAME` DNS record for `api.yourdomain.com` to your platform load balancer (or VPS IP behind Cloudflare / Nginx).
2. Enable **Full (Strict) SSL/TLS** (Cloudflare) or provision **Let's Encrypt Certbot TLS** on Nginx reverse proxy forwarding to `http://127.0.0.1:3000`.
3. `src/main.ts` already enables `app.set('trust proxy', 1)` so rate limiting (`@nestjs/throttler`), `Secure` cookies, and client IPs work accurately behind HTTPS proxies.
4. Update `.env`:
   - `ALLOWED_ORIGINS=https://app.yourdomain.com`
   - `GITHUB_CALLBACK_URL=https://api.yourdomain.com/api/v1/github/callback`
   - Update your GitHub OAuth App's **Authorization callback URL** to match `GITHUB_CALLBACK_URL`.

---

## 4. Backup & Recovery Verification

1. **Automated Verification Command:**
   ```bash
   npm run db:verify-backup
   ```
   Verifies live PostgreSQL connectivity, table counts (`User`, `Repository`, `Scan`, `Finding`), Neon PITR configuration, and `pg_dump` availability.
2. **Manual Encrypted Logical Backup & Restore Drill (Self-Hosted PostgreSQL):**
   ```bash
   pg_dump "$DATABASE_URL" --format=custom --file="backup_$(date +%F).dump"
   pg_restore --clean --if-exists --dbname="$RESTORE_TARGET_DATABASE_URL" "backup_YYYY-MM-DD.dump"
   ```
3. **Neon Cloud PITR:** Restore to any timestamp directly from Neon Console -> **Branches -> Restore / Time Travel**, verify row counts with `npm run db:verify-backup`, and switch `DATABASE_URL` if needed.
