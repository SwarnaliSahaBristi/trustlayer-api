export type SecuritySeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export type SecurityCategory =
  | 'SECRET'
  | 'SAST_OWASP'
  | 'SCA_DEPENDENCY'
  | 'LICENSE'
  | 'AUTH_AUDIT'
  | 'API_AUDIT'
  | 'DATABASE_AUDIT';

export type SecurityDomain =
  | 'AUTHENTICATION'
  | 'API_SECURITY'
  | 'DATABASE'
  | 'SECRETS_CONFIG'
  | 'DEPENDENCIES';

export interface SecurityFinding {
  ruleId?: string;
  title: string;
  description: string;
  severity: SecuritySeverity;
  filePath: string;
  lineNumber?: number;
  codeSnippet?: string;
  category?: SecurityCategory;
  domain?: SecurityDomain;
}

interface PatternRule {
  ruleId: string;
  name: string;
  regex: RegExp;
  severity: SecuritySeverity;
  description: string;
  category: SecurityCategory;
  domain: SecurityDomain;
  fileExtensions?: string[];
}

export class SecurityEngine {
  /**
   * 1. Secret & Sensitive Configuration Patterns (Gitleaks-inspired)
   */
  private static readonly SECRET_PATTERNS: PatternRule[] = [
    {
      ruleId: 'SEC-001',
      name: 'AWS Access Key ID',
      regex: /(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/g,
      severity: 'CRITICAL',
      description: 'Potential exposed AWS Access Key ID found in source code.',
      category: 'SECRET',
      domain: 'SECRETS_CONFIG',
    },
    {
      ruleId: 'SEC-002',
      name: 'Generic Private Key',
      regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g,
      severity: 'CRITICAL',
      description: 'Unencrypted Private Key block committed to source code.',
      category: 'SECRET',
      domain: 'SECRETS_CONFIG',
    },
    {
      ruleId: 'SEC-003',
      name: 'GitHub Personal Access Token',
      regex: /gh[pousr]_[A-Za-z0-9_]{36,255}/g,
      severity: 'CRITICAL',
      description: 'GitHub Personal Access Token or OAuth token exposed.',
      category: 'SECRET',
      domain: 'SECRETS_CONFIG',
    },
    {
      ruleId: 'SEC-004',
      name: 'Generic API Key / Secret in Code',
      regex:
        /(?:api_key|apikey|secret|password|passwd|auth_token|jwt_secret)\s*[:=]\s*['"][a-zA-Z0-9_\-.~!@#$%^&*()+=]{8,}['"]/gi,
      severity: 'HIGH',
      description: 'Hardcoded secret, API key, or password assignment detected.',
      category: 'SECRET',
      domain: 'SECRETS_CONFIG',
    },
    {
      ruleId: 'SEC-005',
      name: 'Database Connection String with Credentials',
      regex: /(?:mongodb|postgres|postgresql|mysql):\/\/[^:]+:[^@]+@/gi,
      severity: 'CRITICAL',
      description: 'Hardcoded database URI with embedded credentials detected.',
      category: 'SECRET',
      domain: 'DATABASE',
    },
    {
      ruleId: 'SEC-006',
      name: 'Stripe API Key',
      regex: /(?:sk_live|rk_live)_[0-9a-zA-Z]{24}/g,
      severity: 'CRITICAL',
      description: 'Exposed Live Stripe Secret Key found.',
      category: 'SECRET',
      domain: 'SECRETS_CONFIG',
    },
    {
      ruleId: 'SEC-007',
      name: 'Slack Webhook URL',
      regex:
        /https:\/\/hooks\.slack\.com\/services\/T[a-zA-Z0-9_]{8}\/B[a-zA-Z0-9_]{8,12}\/[a-zA-Z0-9_]{24}/g,
      severity: 'HIGH',
      description: 'Exposed incoming Slack Webhook URL.',
      category: 'SECRET',
      domain: 'SECRETS_CONFIG',
    },
    {
      ruleId: 'SEC-008',
      name: 'Google Cloud API Key',
      regex: /AIza[0-9A-Za-z\-_]{35}/g,
      severity: 'HIGH',
      description: 'Exposed Google API Key in source code.',
      category: 'SECRET',
      domain: 'SECRETS_CONFIG',
    },
  ];

  /**
   * 2. SAST, OWASP Top 10 & NestJS/Node/React Domain Audit Patterns
   */
  private static readonly CODE_AUDIT_PATTERNS: PatternRule[] = [
    // --- AUTHENTICATION ---
    {
      ruleId: 'AUTH-001',
      name: 'Auth Audit - Hardcoded JWT Signing Secret',
      regex:
        /(?:JwtModule\.register|jwt\.sign)\s*\([^)]*secret\s*:\s*['"][^'"]{3,}['"]|jwt\.sign\s*\([^,]+,\s*['"][^'"]{3,}['"]/gi,
      severity: 'CRITICAL',
      description:
        'JWT is signed with a hardcoded literal secret instead of an environment variable or ConfigService.',
      category: 'AUTH_AUDIT',
      domain: 'AUTHENTICATION',
      fileExtensions: ['.js', '.ts'],
    },
    {
      ruleId: 'AUTH-002',
      name: 'Auth Audit - JWT Token Stored in Browser Storage (React/Frontend)',
      regex:
        /(?:localStorage|sessionStorage)\.setItem\s*\(\s*['"][^'"]*(?:token|jwt|auth|secret)[^'"]*['"]/gi,
      severity: 'HIGH',
      description:
        'Storing JWT or auth tokens in localStorage/sessionStorage exposes them to theft via XSS.',
      category: 'AUTH_AUDIT',
      domain: 'AUTHENTICATION',
      fileExtensions: ['.js', '.jsx', '.ts', '.tsx'],
    },
    {
      ruleId: 'AUTH-003',
      name: 'Auth Audit - Plaintext Password Comparison',
      regex:
        /\b(?:password|passwd)\s*={2,3}\s*[a-zA-Z0-9_.]+\.password|\b[a-zA-Z0-9_.]+\.password\s*={2,3}\s*(?:password|dto\.password|body\.password)/gi,
      severity: 'CRITICAL',
      description:
        'Passwords appear to be compared directly in plaintext instead of using bcrypt/argon2 hash verification.',
      category: 'AUTH_AUDIT',
      domain: 'AUTHENTICATION',
      fileExtensions: ['.js', '.ts'],
    },

    // --- API SECURITY ---
    {
      ruleId: 'API-001',
      name: 'OWASP A03 - Dangerous eval() / Dynamic Code Injection',
      regex: /\b(eval\s*\(|new\s+Function\s*\()/g,
      severity: 'HIGH',
      description:
        'Dynamic code execution with eval() or Function constructor allows Remote Code Execution (RCE).',
      category: 'SAST_OWASP',
      domain: 'API_SECURITY',
      fileExtensions: ['.js', '.jsx', '.ts', '.tsx'],
    },
    {
      ruleId: 'API-002',
      name: 'OWASP A07 - Reflected/DOM Cross-Site Scripting (dangerouslySetInnerHTML)',
      regex: /dangerouslySetInnerHTML/i,
      severity: 'HIGH',
      description:
        'Rendering raw unsanitized HTML can lead to Stored/DOM Cross-Site Scripting (XSS).',
      category: 'SAST_OWASP',
      domain: 'API_SECURITY',
      fileExtensions: ['.jsx', '.tsx', '.js', '.ts'],
    },
    {
      ruleId: 'API-003',
      name: 'OWASP A10 - Potential Server-Side Request Forgery (SSRF)',
      regex: /(?:fetch|axios\.(?:get|post|request))\s*\(\s*(?:req\.query|req\.body|req\.params)\.[a-zA-Z0-9_]+/gi,
      severity: 'HIGH',
      description:
        'Unvalidated user input passed directly into an outbound HTTP request URL (SSRF).',
      category: 'SAST_OWASP',
      domain: 'API_SECURITY',
      fileExtensions: ['.js', '.ts'],
    },
    {
      ruleId: 'API-004',
      name: 'OWASP A05 - Permissive CORS Wildcard',
      regex: /(?:cors\(\s*\{\s*origin\s*:\s*['"]\*['"]|enableCors\s*\(\s*\{\s*origin\s*:\s*(?:true|['"]\*['"]))/gi,
      severity: 'MEDIUM',
      description:
        'Wildcard CORS origin enabled, allowing arbitrary external websites to make credentialed/API requests.',
      category: 'API_AUDIT',
      domain: 'API_SECURITY',
      fileExtensions: ['.js', '.ts'],
    },
    {
      ruleId: 'API-005',
      name: 'API Audit - Unvalidated @Body() Parameter Using Any/Object',
      regex: /@Body\s*\([^)]*\)\s+[a-zA-Z0-9_]+\s*:\s*(?:any|Record<string,\s*any>|object)\b/g,
      severity: 'MEDIUM',
      description:
        'NestJS endpoint accepts raw untyped/any request body, bypassing class-validator DTO whitelist protections.',
      category: 'API_AUDIT',
      domain: 'API_SECURITY',
      fileExtensions: ['.ts'],
    },

    // --- DATABASE SECURITY ---
    {
      ruleId: 'DB-001',
      name: 'OWASP A03 - SQL Injection Vulnerability',
      regex:
        /\$queryRawUnsafe\s*\(|\$executeRawUnsafe\s*\(|query\s*\(\s*['"`].*\$\{.*\}.*['"`]\)/gi,
      severity: 'CRITICAL',
      description:
        'Unsafe raw SQL query constructed with string interpolation or $queryRawUnsafe.',
      category: 'DATABASE_AUDIT',
      domain: 'DATABASE',
      fileExtensions: ['.js', '.ts', '.py', '.php', '.java'],
    },
    {
      ruleId: 'DB-002',
      name: 'Database Audit - Mass Assignment via Unvalidated Request Body',
      regex: /\.(?:create|update|insert|findOneAndUpdate)\s*\(\s*\{\s*data\s*:\s*(?:req\.body|body)\b/gi,
      severity: 'HIGH',
      description:
        'Direct request body passed into database write operation risks Mass Assignment (overwriting role/isAdmin fields).',
      category: 'DATABASE_AUDIT',
      domain: 'DATABASE',
      fileExtensions: ['.js', '.ts'],
    },
    {
      ruleId: 'DB-003',
      name: 'Database Audit - Potential NoSQL Injection ($where / Direct req.body Query)',
      regex: /\$where\s*:|\.find(?:One)?\s*\(\s*req\.(?:body|query)\s*\)/gi,
      severity: 'HIGH',
      description:
        'Passing raw req.body/req.query or $where into NoSQL queries enables operator injection attacks.',
      category: 'DATABASE_AUDIT',
      domain: 'DATABASE',
      fileExtensions: ['.js', '.ts'],
    },

    // --- CRYPTOGRAPHY / CONFIG ---
    {
      ruleId: 'CFG-001',
      name: 'OWASP A02 - Cryptographic Failure (Insecure MD5/SHA1)',
      regex: /\b(createHash\s*\(\s*['"]md5['"]|createHash\s*\(\s*['"]sha1['"])/gi,
      severity: 'MEDIUM',
      description: 'Use of insecure or outdated cryptographic hash algorithm (MD5/SHA1).',
      category: 'SAST_OWASP',
      domain: 'SECRETS_CONFIG',
      fileExtensions: ['.js', '.ts', '.py'],
    },
  ];

  /**
   * 3. Known Vulnerable Dependencies (SCA Audit Table)
   */
  private static readonly RISKY_PACKAGES: Record<
    string,
    { severity: 'CRITICAL' | 'HIGH' | 'MEDIUM'; reason: string }
  > = {
    'event-stream': {
      severity: 'CRITICAL',
      reason: 'Historical malicious injection (CVE-2018-3721).',
    },
    'flatmap-stream': {
      severity: 'CRITICAL',
      reason: 'Known malicious cryptocurrency stealer package.',
    },
    colors: {
      severity: 'HIGH',
      reason: 'Target of supply chain denial-of-service sabotage.',
    },
    faker: {
      severity: 'HIGH',
      reason: 'Target of supply chain denial-of-service sabotage.',
    },
    lodash: {
      severity: 'MEDIUM',
      reason: 'Ensure version is >= 4.17.21 to prevent Prototype Pollution.',
    },
    axios: {
      severity: 'MEDIUM',
      reason: 'Ensure version is >= 1.7.4 to mitigate SSRF & header flaws.',
    },
  };

  /**
   * 4. Risky / Restrictive Open Source Licenses (Copyleft / AGPL compliance)
   */
  private static readonly RESTRICTIVE_LICENSES = ['AGPL-3.0', 'GPL-3.0', 'GPL-2.0', 'SSPL'];

  /**
   * Main scan function across files
   */
  public static async analyzeRepository(
    files: Array<{ path: string; sha: string }>,
    getFileContent: (path: string) => Promise<string | null>,
  ): Promise<SecurityFinding[]> {
    const findings: SecurityFinding[] = [];
    const textExtensions = [
      '.js',
      '.ts',
      '.jsx',
      '.tsx',
      '.json',
      '.env',
      '.yml',
      '.yaml',
      '.py',
      '.go',
      '.java',
      '.php',
      '.sh',
      '.md',
    ];

    for (const file of files) {
      // Path Traversal Defense: Block paths with directory traversal sequences
      if (file.path.includes('..') || file.path.startsWith('/') || file.path.startsWith('\\')) {
        continue;
      }

      const lower = file.path.toLowerCase();

      // Check A: Committed sensitive files (.env, keys)
      if (
        lower.endsWith('.env') ||
        lower.endsWith('.env.local') ||
        lower.endsWith('.env.production') ||
        lower.endsWith('.pem') ||
        lower.endsWith('.key') ||
        lower.endsWith('id_rsa')
      ) {
        findings.push({
          ruleId: 'SEC-000',
          title: 'Exposed Sensitive Credentials File',
          description: `Environment credentials or private key file '${file.path}' is tracked in git.`,
          severity: 'CRITICAL',
          filePath: file.path,
          lineNumber: 1,
          codeSnippet: file.path,
          category: 'SECRET',
          domain: 'SECRETS_CONFIG',
        });
        continue;
      }

      // Check B: File extension & vendor exclusions
      const hasTextExtension = textExtensions.some((ext) => lower.endsWith(ext));
      if (!hasTextExtension) continue;

      if (
        lower.includes('node_modules/') ||
        lower.includes('dist/') ||
        lower.includes('build/') ||
        lower.includes('.min.js') ||
        lower.includes('vendor/')
      ) {
        continue;
      }

      const content = await getFileContent(file.path);
      if (!content) continue;

      // Check C: Dependency Audit & License Compliance (package.json)
      if (lower.endsWith('package.json')) {
        this.auditPackageJson(content, file.path, findings);
      }

      // Check D: Secret Scanning
      this.scanPatternRules(content, file.path, this.SECRET_PATTERNS, findings, false);

      // Check E: SAST, OWASP Top 10 & NestJS/Node/React Code Audits
      this.scanPatternRules(content, file.path, this.CODE_AUDIT_PATTERNS, findings, true);

      // Check F: Structural NestJS Controller Auth Guard Audit
      if (lower.endsWith('.controller.ts')) {
        this.auditNestControllerGuards(content, file.path, findings);
      }

      // Check G: Production Hardening Audit in main.ts (Helmet check)
      if (lower.endsWith('main.ts') && content.includes('NestFactory.create')) {
        this.auditBootstrapHardening(content, file.path, findings);
      }
    }

    return findings;
  }

  /**
   * Shared pattern matcher helper (eliminates duplicated line-scanning logic)
   */
  private static scanPatternRules(
    content: string,
    filePath: string,
    rules: PatternRule[],
    findings: SecurityFinding[],
    breakOnFirstMatchPerFile: boolean,
  ): void {
    const lines = content.split('\n');
    const lowerPath = filePath.toLowerCase();

    for (const rule of rules) {
      if (
        rule.fileExtensions &&
        !rule.fileExtensions.some((ext) => lowerPath.endsWith(ext.toLowerCase()))
      ) {
        continue;
      }

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        rule.regex.lastIndex = 0;
        const isMatch = rule.name.includes('dangerouslySetInnerHTML')
          ? line.includes('dangerouslySetInnerHTML')
          : rule.regex.test(line);
        rule.regex.lastIndex = 0;

        if (isMatch) {
          findings.push({
            ruleId: rule.ruleId,
            title: rule.name,
            description: rule.description,
            severity: rule.severity,
            filePath,
            lineNumber: i + 1,
            codeSnippet: line.trim().slice(0, 140),
            category: rule.category,
            domain: rule.domain,
          });
          if (breakOnFirstMatchPerFile) {
            break;
          }
        }
      }
    }
  }

  /**
   * Structural audit for NestJS controllers: verifies mutation endpoints are protected by @UseGuards
   */
  private static auditNestControllerGuards(
    content: string,
    filePath: string,
    findings: SecurityFinding[],
  ): void {
    const lowerPath = filePath.toLowerCase();
    // Skip public entrypoints like health checks, auth login/register, or OAuth controllers
    if (
      lowerPath.includes('health.controller.ts') ||
      lowerPath.includes('auth.controller.ts') ||
      lowerPath.includes('app.controller.ts')
    ) {
      return;
    }

    const hasClassLevelGuard = /@UseGuards\s*\([^)]+\)[\s\S]*export\s+class\s+/m.test(content);
    if (hasClassLevelGuard) {
      return;
    }

    const lines = content.split('\n');
    const mutationDecoratorRegex = /@(?:Post|Put|Patch|Delete)\s*\(/;

    for (let i = 0; i < lines.length; i++) {
      if (!mutationDecoratorRegex.test(lines[i])) continue;

      // Check +/- 5 lines around the route decorator for a method-level @UseGuards
      const start = Math.max(0, i - 4);
      const end = Math.min(lines.length - 1, i + 4);
      const nearbyWindow = lines.slice(start, end + 1).join('\n');

      if (!nearbyWindow.includes('@UseGuards')) {
        findings.push({
          ruleId: 'AUTH-004',
          title: 'Auth Audit - Mutation Endpoint Missing @UseGuards Protection',
          description:
            'State-changing NestJS route handler (@Post/@Put/@Patch/@Delete) lacks @UseGuards at controller or method level.',
          severity: 'HIGH',
          filePath,
          lineNumber: i + 1,
          codeSnippet: lines[i].trim().slice(0, 140),
          category: 'AUTH_AUDIT',
          domain: 'AUTHENTICATION',
        });
        break;
      }
    }
  }

  /**
   * Audits NestJS bootstrap (main.ts) for missing Helmet / ValidationPipe hardening
   */
  private static auditBootstrapHardening(
    content: string,
    filePath: string,
    findings: SecurityFinding[],
  ): void {
    if (!content.includes('helmet(')) {
      findings.push({
        ruleId: 'API-006',
        title: 'API Audit - Missing Helmet Security Headers Middleware',
        description:
          'NestJS application bootstrap (main.ts) does not configure helmet() to enforce HSTS, CSP, and clickjacking protections.',
        severity: 'MEDIUM',
        filePath,
        lineNumber: 1,
        codeSnippet: 'NestFactory.create(...) without app.use(helmet())',
        category: 'API_AUDIT',
        domain: 'API_SECURITY',
      });
    }

    if (!content.includes('useGlobalPipes')) {
      findings.push({
        ruleId: 'API-007',
        title: 'API Audit - Missing Global ValidationPipe',
        description:
          'NestJS bootstrap does not enable ValidationPipe globally, exposing endpoints to malformed or extra unexpected fields.',
        severity: 'HIGH',
        filePath,
        lineNumber: 1,
        codeSnippet: 'app.useGlobalPipes(new ValidationPipe(...)) is missing',
        category: 'API_AUDIT',
        domain: 'API_SECURITY',
      });
    }
  }

  /**
   * Dependency audit and license compliance for package.json
   */
  private static auditPackageJson(
    content: string,
    filePath: string,
    findings: SecurityFinding[],
  ): void {
    try {
      const pkg = JSON.parse(content) as {
        license?: unknown;
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };

      // 1. License Compliance Checks
      if (pkg.license) {
        const licenseStr = String(pkg.license);
        const licenseUpper = licenseStr.toUpperCase();
        if (this.RESTRICTIVE_LICENSES.some((lic) => licenseUpper.includes(lic))) {
          findings.push({
            ruleId: 'DEP-001',
            title: `Restrictive License Detected: ${licenseStr}`,
            description: `Package declares '${licenseStr}' copyleft license which may force commercial code to be open-sourced.`,
            severity: 'HIGH',
            filePath,
            lineNumber: 1,
            codeSnippet: `"license": "${licenseStr}"`,
            category: 'LICENSE',
            domain: 'DEPENDENCIES',
          });
        }
      }

      // 2. Dependency Vulnerability Checks
      const allDeps: Record<string, string> = {
        ...pkg.dependencies,
        ...pkg.devDependencies,
      };

      for (const [dep, version] of Object.entries(allDeps)) {
        const rule = this.RISKY_PACKAGES[dep];
        if (rule) {
          findings.push({
            ruleId: 'DEP-002',
            title: `Vulnerable Dependency: ${dep}`,
            description: `${rule.reason} (Declared version: ${version})`,
            severity: rule.severity,
            filePath,
            lineNumber: 1,
            codeSnippet: `"${dep}": "${version}"`,
            category: 'SCA_DEPENDENCY',
            domain: 'DEPENDENCIES',
          });
        }
      }
    } catch {
      // ignore invalid json parsing
    }
  }
}
