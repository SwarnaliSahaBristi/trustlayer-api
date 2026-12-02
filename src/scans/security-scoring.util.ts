import { AiService, SeniorDeveloperBreakdown } from '../ai/ai.service';
import { SecurityDomain, SecuritySeverity } from './security.engine';

export type SafetyGrade = 'A' | 'B' | 'C' | 'D' | 'F';
export type DomainStatus = 'SAFE' | 'NEEDS_ATTENTION' | 'AT_RISK';
export type DeploymentVerdict = 'READY' | 'READY_WITH_WARNINGS' | 'BLOCKED';

export interface ScorableFinding {
  id?: string;
  title: string;
  description: string;
  severity: SecuritySeverity | string;
  status?: string;
  filePath?: string | null;
  lineNumber?: number | null;
  codeSnippet?: string | null;
  domain?: SecurityDomain;
}

export interface DomainScoreDetail {
  domain: SecurityDomain;
  label: string;
  score: number;
  grade: SafetyGrade;
  openFindings: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  status: DomainStatus;
}

export interface ProjectSafetyScoreReport {
  overallSafetyScore: number;
  overallGrade: SafetyGrade;
  riskScore: number;
  domains: {
    authentication: DomainScoreDetail;
    apiSecurity: DomainScoreDetail;
    database: DomainScoreDetail;
    secretsConfig: DomainScoreDetail;
    dependencies: DomainScoreDetail;
  };
}

export interface ReadinessFindingItem {
  id?: string;
  title: string;
  description: string;
  severity: string;
  domain: SecurityDomain;
  filePath: string | null;
  lineNumber: number | null;
  codeSnippet: string | null;
  seniorBreakdown: SeniorDeveloperBreakdown;
}

export interface ReadinessChecklistItem {
  domain: SecurityDomain;
  label: string;
  score: number;
  status: 'PASS' | 'WARN' | 'FAIL';
  openIssues: number;
}

export interface PreProductionReadinessReport {
  scanId: string;
  repository: {
    id: string;
    name: string;
    fullName: string;
  };
  scanStatus: string;
  generatedAt: string;
  verdict: DeploymentVerdict;
  readyForProduction: boolean;
  summary: string;
  safetyScore: ProjectSafetyScoreReport;
  checklist: ReadinessChecklistItem[];
  buckets: {
    mustFixBeforeDeploy: ReadinessFindingItem[];
    mediumRisk: ReadinessFindingItem[];
    lowRisk: ReadinessFindingItem[];
  };
  stats: {
    totalFindings: number;
    openCount: number;
    resolvedCount: number;
    ignoredCount: number;
    blockerCount: number;
    mediumCount: number;
    lowCount: number;
  };
  markdownReport: string;
}

const SEVERITY_PENALTY: Record<string, number> = {
  CRITICAL: 35,
  HIGH: 20,
  MEDIUM: 10,
  LOW: 5,
};

const DOMAIN_META: Record<SecurityDomain, string> = {
  AUTHENTICATION: 'Authentication & Authorization',
  API_SECURITY: 'API & Request Security',
  DATABASE: 'Database & Query Security',
  SECRETS_CONFIG: 'Secrets & Cryptography',
  DEPENDENCIES: 'Dependencies & Licenses',
};

const DOMAIN_CLASSIFIERS: Array<{ domain: SecurityDomain; keywords: string[] }> = [
  {
    domain: 'AUTHENTICATION',
    keywords: ['auth audit', 'jwt', 'password', 'useguards', 'localstorage', 'sessionstorage', 'rbac', 'oauth'],
  },
  {
    domain: 'DATABASE',
    keywords: ['sql injection', 'database', 'mass assignment', 'nosql', '$queryrawunsafe'],
  },
  {
    domain: 'DEPENDENCIES',
    keywords: ['vulnerable dependency', 'restrictive license', 'package.json'],
  },
  {
    domain: 'API_SECURITY',
    keywords: ['cors', 'ssrf', 'xss', 'dangerouslysetinnerhtml', 'eval()', 'dynamic code', 'validationpipe', 'helmet', '@body()', 'api audit'],
  },
  {
    domain: 'SECRETS_CONFIG',
    keywords: ['aws access key', 'private key', 'github personal access token', 'api key', 'secret', 'stripe', 'slack webhook', 'google cloud', 'md5', 'sha1', 'credentials file'],
  },
];

/**
 * Maps a finding into one of TrustLayer's 5 security posture domains.
 */
export function classifyFindingDomain(finding: Pick<ScorableFinding, 'title' | 'domain'>): SecurityDomain {
  if (finding.domain) {
    return finding.domain;
  }

  const titleLower = finding.title.toLowerCase();
  for (const matcher of DOMAIN_CLASSIFIERS) {
    if (matcher.keywords.some((kw) => titleLower.includes(kw))) {
      return matcher.domain;
    }
  }

  return 'API_SECURITY';
}

function scoreToGrade(score: number): SafetyGrade {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

function scoreToDomainStatus(score: number, criticalCount: number, highCount: number): DomainStatus {
  if (criticalCount > 0 || score < 60) return 'AT_RISK';
  if (highCount > 0 || score < 90) return 'NEEDS_ATTENTION';
  return 'SAFE';
}

function computeDomainDetail(
  domain: SecurityDomain,
  openFindingsInDomain: ScorableFinding[],
): DomainScoreDetail {
  let penalty = 0;
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;

  for (const finding of openFindingsInDomain) {
    const sev = finding.severity.toUpperCase();
    penalty += SEVERITY_PENALTY[sev] ?? 5;

    if (sev === 'CRITICAL') criticalCount++;
    else if (sev === 'HIGH') highCount++;
    else if (sev === 'MEDIUM') mediumCount++;
    else if (sev === 'LOW') lowCount++;
  }

  const score = Math.max(0, 100 - Math.min(penalty, 100));

  return {
    domain,
    label: DOMAIN_META[domain],
    score,
    grade: scoreToGrade(score),
    openFindings: openFindingsInDomain.length,
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    status: scoreToDomainStatus(score, criticalCount, highCount),
  };
}

/**
 * Calculates aggregate Risk Score (0 = safe, 100 = critical) from open findings.
 */
export function calculateAggregateRiskScore(findings: Array<{ severity: string; status?: string }>): number {
  const active = findings.filter((f) => !f.status || f.status === 'OPEN');
  if (active.length === 0) return 0;

  let score = 0;
  for (const finding of active) {
    score += SEVERITY_PENALTY[finding.severity.toUpperCase()] ?? 5;
  }

  return Math.min(score, 100);
}

/**
 * Calculates Project Safety Score (0-100 where 100 = fully safe) across all 5 domains.
 */
export function calculateProjectSafetyScore(findings: ScorableFinding[]): ProjectSafetyScoreReport {
  const openFindings = findings.filter((f) => !f.status || f.status === 'OPEN');

  const grouped: Record<SecurityDomain, ScorableFinding[]> = {
    AUTHENTICATION: [],
    API_SECURITY: [],
    DATABASE: [],
    SECRETS_CONFIG: [],
    DEPENDENCIES: [],
  };

  for (const finding of openFindings) {
    const domain = classifyFindingDomain(finding);
    grouped[domain].push(finding);
  }

  const authentication = computeDomainDetail('AUTHENTICATION', grouped.AUTHENTICATION);
  const apiSecurity = computeDomainDetail('API_SECURITY', grouped.API_SECURITY);
  const database = computeDomainDetail('DATABASE', grouped.DATABASE);
  const secretsConfig = computeDomainDetail('SECRETS_CONFIG', grouped.SECRETS_CONFIG);
  const dependencies = computeDomainDetail('DEPENDENCIES', grouped.DEPENDENCIES);

  const allScores = [
    authentication.score,
    apiSecurity.score,
    database.score,
    secretsConfig.score,
    dependencies.score,
  ];
  const avgDomainScore = allScores.reduce((acc, s) => acc + s, 0) / allScores.length;
  const minDomainScore = Math.min(...allScores);

  // Weight lowest domain heavily so a single critical Auth or DB hole prevents an artificially high A grade
  const overallSafetyScore =
    openFindings.length === 0
      ? 100
      : Math.max(0, Math.min(100, Math.round(avgDomainScore * 0.4 + minDomainScore * 0.6)));

  return {
    overallSafetyScore,
    overallGrade: scoreToGrade(overallSafetyScore),
    riskScore: calculateAggregateRiskScore(openFindings),
    domains: {
      authentication,
      apiSecurity,
      database,
      secretsConfig,
      dependencies,
    },
  };
}

function toReadinessFindingItem(finding: ScorableFinding, aiService: AiService): ReadinessFindingItem {
  return {
    id: finding.id,
    title: finding.title,
    description: finding.description,
    severity: finding.severity,
    domain: classifyFindingDomain(finding),
    filePath: finding.filePath ?? null,
    lineNumber: finding.lineNumber ?? null,
    codeSnippet: finding.codeSnippet ?? null,
    seniorBreakdown: aiService.buildSeniorBreakdownSync({
      title: finding.title,
      description: finding.description,
      severity: finding.severity,
      filePath: finding.filePath,
      lineNumber: finding.lineNumber,
      codeSnippet: finding.codeSnippet,
    }),
  };
}

/**
 * Generates the Pre-production Readiness Report categorizing Blockers, Medium Risk, and Low Risk issues.
 */
export function buildPreProductionReadinessReport(params: {
  scanId: string;
  scanStatus: string;
  repository: { id: string; name: string; fullName: string };
  findings: ScorableFinding[];
  aiService: AiService;
}): PreProductionReadinessReport {
  const { scanId, scanStatus, repository, findings, aiService } = params;

  const openFindings = findings.filter((f) => !f.status || f.status === 'OPEN');
  const resolvedCount = findings.filter((f) => f.status === 'RESOLVED').length;
  const ignoredCount = findings.filter((f) => f.status === 'IGNORED').length;

  const safetyScore = calculateProjectSafetyScore(findings);

  const mustFixBeforeDeploy: ReadinessFindingItem[] = [];
  const mediumRisk: ReadinessFindingItem[] = [];
  const lowRisk: ReadinessFindingItem[] = [];

  for (const finding of openFindings) {
    const item = toReadinessFindingItem(finding, aiService);
    const sev = finding.severity.toUpperCase();

    if (sev === 'CRITICAL' || sev === 'HIGH') {
      mustFixBeforeDeploy.push(item);
    } else if (sev === 'MEDIUM') {
      mediumRisk.push(item);
    } else {
      lowRisk.push(item);
    }
  }

  let verdict: DeploymentVerdict = 'READY';
  let summary = `All security checks passed (Safety Score: ${safetyScore.overallSafetyScore}/100, Grade ${safetyScore.overallGrade}). Safe to deploy to production.`;

  if (scanStatus !== 'COMPLETED') {
    verdict = 'BLOCKED';
    summary = `Deployment blocked: Scan status is currently '${scanStatus}'. Wait for scan completion before deploying.`;
  } else if (mustFixBeforeDeploy.length > 0) {
    verdict = 'BLOCKED';
    summary = `Deployment BLOCKED: ${mustFixBeforeDeploy.length} critical/high blocker issue(s) must be fixed before going to production.`;
  } else if (mediumRisk.length > 0) {
    verdict = 'READY_WITH_WARNINGS';
    summary = `Ready with warnings: No critical/high blockers found, but ${mediumRisk.length} medium-risk issue(s) should be addressed promptly.`;
  }

  const domainDetails = Object.values(safetyScore.domains);
  const checklist: ReadinessChecklistItem[] = domainDetails.map((d) => ({
    domain: d.domain,
    label: d.label,
    score: d.score,
    status: d.status === 'AT_RISK' ? 'FAIL' : d.status === 'NEEDS_ATTENTION' ? 'WARN' : 'PASS',
    openIssues: d.openFindings,
  }));

  const markdownLines = [
    `# TrustLayer Pre-production Readiness Report: ${repository.fullName}`,
    `- **Deployment Verdict:** ${verdict}`,
    `- **Project Safety Score:** ${safetyScore.overallSafetyScore}/100 (Grade ${safetyScore.overallGrade})`,
    `- **Summary:** ${summary}`,
    '',
    '## Domain Health Breakdown',
    ...checklist.map((c) => `- **${c.label}:** ${c.score}/100 (${c.status}) — ${c.openIssues} open issue(s)`),
    '',
    `## Must-Fix Blockers Before Deploy (${mustFixBeforeDeploy.length})`,
    ...(mustFixBeforeDeploy.length > 0
      ? mustFixBeforeDeploy.map(
          (b) => `- **[${b.severity}] ${b.title}** (${b.filePath ?? 'N/A'}:${b.lineNumber ?? 1}) — ${b.seniorBreakdown.learningTakeaway}`,
        )
      : ['- None']),
    '',
    `## Medium Risk (${mediumRisk.length})`,
    ...(mediumRisk.length > 0
      ? mediumRisk.map((m) => `- **${m.title}** (${m.filePath ?? 'N/A'}:${m.lineNumber ?? 1})`)
      : ['- None']),
    '',
    `## Low Risk Advisories (${lowRisk.length})`,
    ...(lowRisk.length > 0
      ? lowRisk.map((l) => `- **${l.title}** (${l.filePath ?? 'N/A'}:${l.lineNumber ?? 1})`)
      : ['- None']),
  ];

  return {
    scanId,
    repository,
    scanStatus,
    generatedAt: new Date().toISOString(),
    verdict,
    readyForProduction: verdict !== 'BLOCKED',
    summary,
    safetyScore,
    checklist,
    buckets: {
      mustFixBeforeDeploy,
      mediumRisk,
      lowRisk,
    },
    stats: {
      totalFindings: findings.length,
      openCount: openFindings.length,
      resolvedCount,
      ignoredCount,
      blockerCount: mustFixBeforeDeploy.length,
      mediumCount: mediumRisk.length,
      lowCount: lowRisk.length,
    },
    markdownReport: markdownLines.join('\n'),
  };
}
