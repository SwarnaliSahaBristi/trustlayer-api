# TrustLayer AI API

**Developer-focused Code Security & Pre-production Readiness Platform** built with **NestJS**, **Prisma 7 (PostgreSQL / Neon)**, **BullMQ + Redis**, and **Gemini AI**.

TrustLayer AI goes beyond generic vulnerability scanners by focusing specifically on **NestJS, Node.js, and React** security posture—scoring Authentication, API, Database, Secrets, and Dependencies separately, explaining every issue like a Senior Security Engineer, and generating an actionable **Pre-production Readiness Report** before you deploy.

---

## Core Differentiators

1. **Project Safety Score (0–100 & Grade A–F)**
   - Calculates an overall **Project Safety Score** alongside dedicated domain scores for:
     - **Authentication & Authorization** (missing `@UseGuards`, hardcoded JWT secrets, plaintext password checks, `localStorage` token leaks)
     - **API & Request Security** (SSRF, XSS `dangerouslySetInnerHTML`, `eval()`, wildcard CORS, missing `helmet()` / `ValidationPipe`, untyped `@Body()`)
     - **Database & Query Security** (SQL injection `$queryRawUnsafe`, Mass Assignment `data: req.body`, NoSQL injection)
     - **Secrets & Cryptography** (AWS/Stripe/GitHub/GCP/Slack keys, DB URIs, `.env`/`.pem` leaks, MD5/SHA1)
     - **Dependencies & Licenses** (compromised npm packages & restrictive copyleft licenses)
2. **"Explain Like a Senior Developer" AI Mentorship**
   - Powered by **Google Gemini (`gemini-2.0-flash`)** with a deterministic offline security heuristic fallback.
   - Every finding includes a structured 6-part `seniorBreakdown`:
     - `whyItHappened` — beginner-friendly root cause
     - `howToExploit` — realistic attacker scenario
     - `howToFix` — step-by-step remediation
     - `beforeCode` & `afterCode` — concrete vulnerable vs secure code snippets
     - `learningTakeaway` — key engineering rule to remember
3. **Pre-production Readiness Report**
   - Single-call deployment gate (`READY`, `READY_WITH_WARNINGS`, or `BLOCKED`) separating **Must-Fix Blockers (`CRITICAL`/`HIGH`)**, **Medium Risk**, and **Low Risk** advisories, plus a copy-ready Markdown summary (`markdownReport`).

---

## Tech Stack

- **Framework:** NestJS 12, TypeScript (Strict Mode)
- **Database & ORM:** PostgreSQL (Neon PITR / Docker Postgres 16) + Prisma 7 (`@prisma/adapter-pg`)
- **Background Jobs:** BullMQ + Redis (Upstash TLS / Docker Redis 7) with standalone worker process (`src/worker.ts`)
- **Security & Hardening:** AES-256-GCM GitHub token encryption, JWT Access + Refresh Token Rotation (with reuse detection), Helmet, Throttler Rate Limiting, SSRF/Path Traversal/Archive Limits, Global Validation & Exception Filtering
- **Documentation & Monitoring:** Swagger OpenAPI (`/api/docs`), Health & APM Metrics (`/api/v1/health`, `/api/v1/health/metrics`), Slow Query logging (> 200ms), Slack/Discord Webhook Alerting
- **Quality & CI/CD:** Oxlint, TypeScript `tsc --noEmit`, Jest + Supertest E2E Suite, Multi-stage Docker, Docker Compose, GitHub Actions

---

## Quick Start (Local Development)

### 1. Prerequisites
- Node.js 22+
- PostgreSQL (or Neon DB)
- Redis (or Upstash Redis)

### 2. Install Dependencies & Configure Environment
```bash
npm install
cp .env.example .env
```
Fill in your PostgreSQL, Redis, JWT secrets, and GitHub OAuth credentials inside `.env`.

### 3. Generate Prisma Client & Sync Schema
```bash
npx prisma generate --schema=prisma/schema.prisma
npx prisma db push --schema=prisma/schema.prisma --config=prisma7.config.ts
```

### 4. Run the Server
```bash
# Development mode (API + embedded BullMQ worker)
npm run start:dev
```
- **API Base URL:** `http://localhost:3000/api/v1`
- **Swagger Docs:** `http://localhost:3000/api/docs`

---

## Running with Docker Compose (API + Redis + Worker + PostgreSQL)

To run the decoupled API container, dedicated BullMQ Worker container, PostgreSQL, and Redis together:

```bash
docker compose up -d --build
```

For full cloud deployment (Render / Railway / VPS), Custom Domain & HTTPS proxy setup, and backup recovery drills, see [DEPLOYMENT.md](./DEPLOYMENT.md).

---

## Key API Endpoints (`/api/v1`)

| Module | Endpoint | Description |
| :--- | :--- | :--- |
| **Health & APM** | `GET /health` | API & PostgreSQL connectivity status |
| | `GET /health/metrics` | Node.js CPU, RSS/Heap memory & uptime metrics |
| **Auth** | `POST /auth/register`, `POST /auth/login` | Register / Login (JWT + HttpOnly Refresh Cookie) |
| | `POST /auth/refresh`, `POST /auth/logout` | Refresh Token Rotation & reuse detection |
| | `GET /auth/me`, `DELETE /auth/account` | Profile & GDPR permanent account deletion |
| **GitHub** | `GET /github/connect`, `GET /github/callback` | CSRF-protected GitHub OAuth & encrypted token storage |
| **Repositories** | `GET /repositories/github`, `POST /repositories/import` | List GitHub repos & import for scanning |
| | `GET /repositories`, `GET /repositories/:id`, `DELETE /repositories/:id` | Manage imported repositories |
| **Scans & Reports** | `POST /scans/:repositoryId`, `GET /scans/:scanId` | Queue background scan & inspect findings + Safety Score |
| | `GET /scans/:scanId/readiness-report` | Pre-production Readiness Report for a scan |
| | `GET /scans/repository/:repositoryId/readiness-report` | Readiness Report from a repository's latest scan |
| | `POST /scans/findings/:findingId/ai-explain` | Generate Senior Dev AI explanation on demand |
| | `PATCH /scans/findings/:findingId/status` | Mark finding `OPEN`, `RESOLVED`, or `IGNORED` |
| | `POST /scans/repository/:repositoryId/rescan` | Trigger rescan & fix verification |
| | `GET /scans/queue/metrics` | Real-time BullMQ queue job counts |
| | `DELETE /scans/repository/:repositoryId/history` | Cleanup scan history (`?days=30`) |
| **Dashboard** | `GET /dashboard/summary` | Consolidated metrics, Project Safety Score & top risks |

---

## Testing, Linting & Backup Verification

```bash
# Lint codebase (Oxlint)
npm run lint

# Strict TypeScript type checking
npx tsc --noEmit

# Build API & Worker bundles (dist/main.js & dist/worker.js)
npm run build

# Run full E2E & unit test suite (18 suites, 65 tests)
npm run test:e2e

# Verify PostgreSQL connectivity, table counts & backup readiness
npm run db:verify-backup
```
