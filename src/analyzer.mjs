export const DEFAULT_SKILLS_MAX = 16;
export const DEFAULT_RULES_MAX_KB = 15;

const MCP_CATEGORY_PATTERNS = [
  {
    category: 'browser',
    pattern: /(?:playwright|chrome-devtools|devtools|turbo-browser|puppeteer|browserbase|browser-use|selenium|cypress|skyvern|browser)/i,
  },
  {
    category: 'database',
    pattern: /(?:supabase|postgres|postgresql|mysql|sqlite|prisma|neon|planetscale|mongodb|redis|db-mcp)/i,
  },
  {
    category: 'memory',
    pattern: /(?:basic-memory|memory|mem0|zep|knowledge-graph|obsidian|ai-brain)/i,
  },
  {
    category: 'search',
    pattern: /(?:brave-search|exa|tavily|perplexity|firecrawl|serper|google-search|duckduckgo)/i,
  },
  {
    category: 'git',
    pattern: /(?:github|gitlab|bitbucket|git-mcp)/i,
  },
  {
    category: 'filesystem',
    pattern: /(?:filesystem|fs-mcp|local-fs)/i,
  },
  {
    category: 'desktop',
    pattern: /(?:turbo-desktop|windows-mcp|desktop-commander|pyautogui|uia)/i,
  },
  {
    category: 'mobile',
    pattern: /(?:turbo-android|android-mcp|adb-mcp|ios-mcp)/i,
  },
  {
    category: 'automation',
    pattern: /(?:n8n|zapier|make-mcp|Activepieces)/i,
  },
];

const KNOWN_MCP_TOKEN_ESTIMATES = {
  'turbo-browser': 2441,
  'turbo-browser-mcp': 2441,
  'turbo-desktop': 1980,
  'turbo-android': 1850,
  playwright: 12800,
  '@playwright/mcp': 12800,
  'chrome-devtools': 14500,
  'chrome-devtools-mcp': 14500,
  puppeteer: 8400,
  github: 18200,
  'github-mcp': 18200,
  supabase: 8600,
  'supabase-rls-check': 1650,
  'n8n-mcp': 9200,
  blender: 4200,
  'basic-memory': 2100,
  'workspace-mcp': 3200,
};

/**
 * Classifies an MCP server name (and optionally command/args) into a functional category
 * and estimates its tool-definition token cost.
 */
export function classifyMcpServer(server) {
  const name = typeof server === 'string' ? server : server?.name || '';
  const lowerName = name.toLowerCase();
  const cmdAndArgs = typeof server === 'object' && server !== null
    ? [server.command || '', ...(server.args || [])].join(' ').toLowerCase()
    : '';

  let category = 'general';
  for (const rule of MCP_CATEGORY_PATTERNS) {
    if (rule.pattern.test(lowerName) || rule.pattern.test(cmdAndArgs)) {
      category = rule.category;
      break;
    }
  }

  let estimatedTokens = KNOWN_MCP_TOKEN_ESTIMATES[lowerName] || null;
  if (estimatedTokens === null) {
    for (const [knownKey, tok] of Object.entries(KNOWN_MCP_TOKEN_ESTIMATES)) {
      if (lowerName.includes(knownKey) || cmdAndArgs.includes(knownKey)) {
        estimatedTokens = tok;
        break;
      }
    }
  }
  if (estimatedTokens === null) {
    estimatedTokens = category === 'browser' ? 9500 : 3500;
  }

  return {
    category,
    estimatedTokens,
  };
}

/**
 * Analyzes the raw scan result from scanEnvironment() against configured thresholds.
 */
export function analyzeScanResult(scanResult, options = {}) {
  const skillsMax = Number.isFinite(Number(options.skillsMax))
    ? Number(options.skillsMax)
    : DEFAULT_SKILLS_MAX;
  const rulesMaxKb = Number.isFinite(Number(options.rulesMaxKb))
    ? Number(options.rulesMaxKb)
    : DEFAULT_RULES_MAX_KB;

  const warnings = [];
  const securityFlags = [];
  const recommendations = [];

  // 1. Analyze Skills & Executable Scripts
  let totalActiveSkills = 0;
  let totalSkillFrontmatterTokens = 0;

  const skillsAnalysis = (scanResult.skillsByProvider || []).map((group) => {
    const exceedsMax = group.exists && group.activeCount > skillsMax;
    totalActiveSkills += group.activeCount;
    totalSkillFrontmatterTokens += group.estimatedFrontmatterTokens;

    if (exceedsMax) {
      warnings.push({
        code: 'SKILL_BLOAT',
        provider: group.provider,
        message: `${group.provider} has ${group.activeCount} active skills (max ${skillsMax}, ~${group.estimatedFrontmatterTokens} frontmatter tokens)`,
      });
    }

    if (group.executableScripts && group.executableScripts.length > 0) {
      const sampleNames = group.executableScripts.slice(0, 5).map((s) => s.relativePath);
      const flagEntry = {
        code: 'SKILL_EXECUTABLE_SCRIPT',
        provider: group.provider,
        count: group.executableScripts.length,
        files: group.executableScripts.map((s) => s.relativePath),
        message: `${group.executableScripts.length} executable script file(s) inside ${group.provider} active skills: ${sampleNames.join(', ')}`,
      };
      securityFlags.push(flagEntry);
    }

    if (group.suspiciousPatterns && group.suspiciousPatterns.length > 0) {
      const sample = group.suspiciousPatterns.slice(0, 5).map((p) => `${p.skill}:${p.rule}`);
      const flagEntry = {
        code: 'SKILL_SUSPICIOUS_INSTRUCTION',
        provider: group.provider,
        count: group.suspiciousPatterns.length,
        findings: group.suspiciousPatterns,
        message: `${group.suspiciousPatterns.length} suspicious instruction pattern(s) (OWASP MCP03) in ${group.provider} skills: ${sample.join(', ')}`,
      };
      securityFlags.push(flagEntry);
      warnings.push({
        code: 'SKILL_SUSPICIOUS_INSTRUCTION',
        provider: group.provider,
        message: flagEntry.message,
      });
    }

    if (group.deadSkillRefs && group.deadSkillRefs.length > 0) {
      const sample = group.deadSkillRefs.slice(0, 5).map((r) => r.ref);
      warnings.push({
        code: 'DEAD_SKILL_ROUTER_PATH',
        provider: group.provider,
        count: group.deadSkillRefs.length,
        refs: group.deadSkillRefs,
        message: `${group.provider} has ${group.deadSkillRefs.length} dead SKILL.md router reference(s): ${sample.join(', ')}`,
      });
    }

    return {
      ...group,
      exceedsMax,
      status: !group.exists ? 'MISSING' : exceedsMax ? 'WARN: BLOAT' : 'OK',
    };
  });

  // 2. Analyze MCP Servers & Category Overlaps
  let totalEnabledMcps = 0;
  let totalDisabledMcps = 0;
  let totalEstimatedMcpTokens = 0;
  let savedDisabledMcpTokens = 0;
  const duplicateCategories = [];

  const mcpAnalysis = (scanResult.mcpConfigs || []).map((clientCfg) => {
    if (clientCfg.parseError) {
      warnings.push({
        code: 'MCP_CONFIG_PARSE_ERROR',
        provider: clientCfg.client,
        message: `Failed to parse ${clientCfg.client} MCP config (${clientCfg.path}): ${clientCfg.parseError}`,
      });
    }

    const enrichedServers = (clientCfg.servers || []).map((srv) => {
      const { category, estimatedTokens } = classifyMcpServer(srv);
      if (srv.enabled) {
        totalEnabledMcps += 1;
        totalEstimatedMcpTokens += estimatedTokens;
      } else {
        totalDisabledMcps += 1;
        savedDisabledMcpTokens += estimatedTokens;
      }
      return {
        ...srv,
        category,
        estimatedTokens,
      };
    });

    const enabledServers = enrichedServers.filter((s) => s.enabled);
    const disabledServers = enrichedServers.filter((s) => !s.enabled);

    // Check category overlaps among enabled servers in this client
    const byCategory = new Map();
    for (const srv of enabledServers) {
      if (srv.category === 'general') continue;
      if (!byCategory.has(srv.category)) {
        byCategory.set(srv.category, []);
      }
      byCategory.get(srv.category).push(srv);
    }

    const clientOverlaps = [];
    for (const [category, serversInCat] of byCategory.entries()) {
      if (serversInCat.length > 1) {
        const names = serversInCat.map((s) => s.name);
        const combinedTokens = serversInCat.reduce((acc, s) => acc + s.estimatedTokens, 0);
        const overlap = {
          client: clientCfg.client,
          category,
          servers: names,
          combinedTokens,
        };
        clientOverlaps.push(overlap);
        duplicateCategories.push(overlap);

        warnings.push({
          code: 'DUPLICATE_MCP_CATEGORY',
          provider: clientCfg.client,
          category,
          servers: names,
          message: `${clientCfg.client} has duplicate ${category} MCPs enabled: [${names.join(', ')}] (~${combinedTokens} est. schema tokens)`,
        });

        if (category === 'browser') {
          recommendations.push(
            `Disable redundant browser MCPs in ${clientCfg.client} (${names.join(', ')}). Keep a single compact server such as turbo-browser (~2,441 schema tokens).`
          );
        }
      }
    }

    return {
      client: clientCfg.client,
      path: clientCfg.path,
      exists: clientCfg.exists,
      parseError: clientCfg.parseError,
      servers: enrichedServers,
      enabledServers: enabledServers.map((s) => s.name),
      disabledServers: disabledServers.map((s) => s.name),
      overlaps: clientOverlaps,
    };
  });

  // 3. Analyze Always-Loaded Rules
  let totalRulesBytes = 0;
  let totalRulesTokens = 0;

  const rulesAnalysis = (scanResult.ruleFiles || []).map((file) => {
    totalRulesBytes += file.bytes;
    totalRulesTokens += file.estimatedTokens;
    const exceedsMax = file.kb > rulesMaxKb;

    if (exceedsMax) {
      warnings.push({
        code: 'RULE_BLOAT',
        provider: file.provider,
        file: file.name,
        kb: file.kb,
        message: `${file.name} is ${file.kb.toFixed(1)} KB (exceeds ${rulesMaxKb} KB limit, ~${file.estimatedTokens} tokens)`,
      });
    }

    return {
      ...file,
      exceedsMax,
      status: exceedsMax ? `WARN: >${rulesMaxKb}KB` : 'OK',
    };
  });

  const totalRulesKb = Number((totalRulesBytes / 1024).toFixed(2));

  // Optional strict-mode treatment of executable scripts if requested
  if (options.failOnScripts && securityFlags.length > 0) {
    for (const flag of securityFlags) {
      warnings.push({
        code: flag.code,
        provider: flag.provider,
        message: flag.message,
      });
    }
  }

  return {
    thresholds: {
      skillsMax,
      rulesMaxKb,
    },
    skills: {
      providers: skillsAnalysis,
      totalActiveSkills,
      totalSkillFrontmatterTokens,
    },
    mcps: {
      clients: mcpAnalysis,
      totalEnabledMcps,
      totalDisabledMcps,
      totalEstimatedMcpTokens,
      savedDisabledMcpTokens,
      duplicateCategories,
    },
    rules: {
      files: rulesAnalysis,
      totalRulesBytes,
      totalRulesKb,
      totalRulesTokens,
    },
    securityFlags,
    warnings,
    recommendations,
    summary: {
      warningCount: warnings.length,
      securityFlagCount: securityFlags.length,
      totalEstimatedStartupTokens:
        totalSkillFrontmatterTokens + totalEstimatedMcpTokens + totalRulesTokens,
      passed: warnings.length === 0,
    },
  };
}
