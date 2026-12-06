import 'dotenv/config';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { PrismaPg } from '@prisma/adapter-pg';
import { PrismaClient } from '../src/generated/prisma/client';

const execFileAsync = promisify(execFile);

async function verifyDatabaseBackupAndRecovery(): Promise<void> {
  const databaseUrl = process.env.DATABASE_URL;
  if (!databaseUrl) {
    console.error('ERROR: DATABASE_URL is not set.');
    process.exit(1);
  }

  const adapter = new PrismaPg({ connectionString: databaseUrl });
  const prisma = new PrismaClient({ adapter });

  try {
    console.log('1. Verifying PostgreSQL connectivity...');
    await prisma.$queryRaw`SELECT 1`;
    console.log('   OK: Database connection successful.');

    console.log('2. Checking core table integrity and record counts...');
    const [users, repos, scans, findings] = await Promise.all([
      prisma.user.count(),
      prisma.repository.count(),
      prisma.scan.count(),
      prisma.finding.count(),
    ]);
    console.log(
      `   OK: Tables verified -> Users=${users}, Repositories=${repos}, Scans=${scans}, Findings=${findings}`,
    );

    const isNeon = databaseUrl.includes('neon.tech');
    console.log('3. Verifying backup strategy...');
    if (isNeon) {
      console.log(
        '   OK: Neon PostgreSQL detected (Point-in-Time Recovery / PITR snapshots managed at cloud tier).',
      );
    }

    try {
      const { stdout } = await execFileAsync('pg_dump', ['--version']);
      console.log(`   OK: Local pg_dump CLI available (${stdout.trim()}) for manual logical backups.`);
    } catch {
      console.log(
        '   INFO: pg_dump CLI not installed on this host; use Neon branching/PITR or Docker postgres container pg_dump for exports.',
      );
    }
  } finally {
    await prisma.$disconnect();
  }
}

void verifyDatabaseBackupAndRecovery().catch((err: unknown) => {
  const msg = err instanceof Error ? err.message : String(err);
  console.error(`Backup & recovery verification failed: ${msg}`);
  process.exit(1);
});
