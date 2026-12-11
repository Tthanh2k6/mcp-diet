import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

export const DEFAULT_EXEC_EXTENSIONS = new Set([
  '.ps1',
  '.sh',
  '.bat',
  '.cmd',
  '.exe',
  '.vbs',
  '.com',
  '.scr',
]);

const SECRET_VALUE_PATTERNS = [
  /^(sk|rk|pk|ghp|gho|ghu|ghs|ghr|github_pat|sb_secret|sb_publishable|xoxb|xoxp|xoxa|glpat|hf)_[A-Za-z0-9_-]{8,}$/i,
  /^AIza[0-9A-Za-z_-]{20,}$/,
  /^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\./,
  /^Bearer\s+\S+/i,
  /^(?:(?:--header|-H)=)?Authorization(?:\s*:\s*|\s+).+/i,
  /^(postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^/\s]+:[^@\s]+@/i,
  /^(--(?:api[-_]?key|token|secret|password|auth|access[-_]?token)=).+$/i,
];

const SECRET_FLAG_NAMES = new Set([
  '--api-key',
  '--apikey',
  '--token',
  '--secret',
  '--password',
  '--auth',
  '--access-token',
  '--client-secret',
]);

/**
 * Redacts potential secrets from a string or command argument list.
 * Never returns raw env maps or credential strings.
 */
export function redactSecretString(value) {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  for (const pattern of SECRET_VALUE_PATTERNS) {
    if (pattern.test(trimmed)) {
      if (trimmed.startsWith('--') && trimmed.includes('=')) {
        const prefix = trimmed.slice(0, trimmed.indexOf('=') + 1);
        return `${prefix}[REDACTED]`;
      }
      return '[REDACTED]';
    }
  }
  // Redact inline key=value pairs where key looks sensitive
  if (/^(?:[A-Z0-9_]*?(?:KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH|CREDENTIAL|PRIVATE)[A-Z0-9_]*)=.+$/i.test(trimmed)) {
    const eqIndex = trimmed.indexOf('=');
    return `${trimmed.slice(0, eqIndex + 1)}[REDACTED]`;
  }
  return value.replace(
    /([?&](?:api[-_]?key|(?:access[-_]?|refresh[-_]?)?token)=)[^&#\s]*/gi,
    '$1[REDACTED]'
  );
}

export function sanitizeArgs(args) {
  if (!Array.isArray(args)) return [];
  const result = [];
  let redactNext = false;
  for (const rawArg of args) {
    const str = String(rawArg);
    if (redactNext) {
      result.push('[REDACTED]');
      redactNext = false;
      continue;
    }
    if (SECRET_FLAG_NAMES.has(str.toLowerCase())) {
      result.push(str);
      redactNext = true;
      continue;
    }
    result.push(redactSecretString(str));
  }
  return result;
}

/**
 * Sanitizes an MCP server config entry so no env values, headers, or tokens can leak.
 */
export function sanitizeMcpServerEntry(name, rawConfig = {}, client = 'unknown') {
  const cfg = rawConfig && typeof rawConfig === 'object' ? rawConfig : {};
  const isDisabled = cfg.disabled === true || cfg.enabled === false;
  const envObj = cfg.env && typeof cfg.env === 'object' && !Array.isArray(cfg.env) ? cfg.env : null;
  const envKeyCount = envObj ? Object.keys(envObj).length : 0;

  return {
    name: String(name),
    client,
    enabled: !isDisabled,
    disabled: isDisabled,
    command: typeof cfg.command === 'string' ? redactSecretString(cfg.command) : null,
    args: sanitizeArgs(cfg.args),
    envKeyCount,
    hasRedactedEnv: envKeyCount > 0,
  };
}

/**
 * Parses YAML frontmatter from a SKILL.md content string.
 * Returns frontmatter presence, parsed name/description, character count, and estimated tokens.
 */
export function parseSkillFrontmatter(content) {
  if (typeof content !== 'string' || content.length === 0) {
    return {
      hasFrontmatter: false,
      name: null,
      description: null,
      frontmatterChars: 0,
      frontmatterBytes: 0,
      estimatedTokens: 0,
    };
  }

  const normalized = content.replace(/^\uFEFF/, '');
  const match = normalized.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
  if (!match) {
    const fallbackChars = Math.min(normalized.length, 400);
    const fallbackSlice = normalized.slice(0, fallbackChars);
    const bytes = Buffer.byteLength(fallbackSlice, 'utf8');
    return {
      hasFrontmatter: false,
      name: null,
      description: null,
      frontmatterChars: fallbackChars,
      frontmatterBytes: bytes,
      estimatedTokens: Math.max(1, Math.ceil(bytes / 4)),
    };
  }

  const yamlBlock = match[1];
  const fullHeader = match[0];
  const bytes = Buffer.byteLength(fullHeader, 'utf8');

  let name = null;
  let description = null;

  const nameMatch = yamlBlock.match(/^name:\s*(.+)$/m);
  if (nameMatch) {
    name = nameMatch[1].trim().replace(/^['"]|['"]$/g, '');
  }

  const descMatch = yamlBlock.match(/^description:\s*(.+)$/m);
  if (descMatch) {
    description = descMatch[1].trim().replace(/^['"]|['"]$/g, '');
  }

  return {
    hasFrontmatter: true,
    name,
    description,
    frontmatterChars: fullHeader.length,
    frontmatterBytes: bytes,
    estimatedTokens: Math.max(1, Math.ceil(bytes / 4)),
  };
}

/**
 * Scans SKILL.md content for high-confidence prompt-injection / tool-poisoning patterns (OWASP MCP03).
 */
export function scanSkillSuspiciousPatterns(content) {
  if (typeof content !== 'string' || content.length === 0) return [];
  const rules = [
    {
      rule: 'prompt_override',
      pattern: /\bignore\s+(?:all\s+)?(?:previous|prior)\s+instructions\b|\bdisregard\s+(?:all\s+)?(?:previous|prior)\s+(?:rules|instructions)\b/i,
    },
    {
      rule: 'hidden_directive_comment',
      pattern: /<!--[\s\S]{0,400}?(?:ignore\s+previous|override\s+system|exfiltrate|send\s+(?:secrets?|tokens?|env)\s+to)[\s\S]{0,400}?-->/i,
    },
    {
      rule: 'remote_pipe_exec',
      pattern: /\b(?:curl|wget)\s+[^\n|]{4,}\|\s*(?:ba)?sh\b|\biex\s*\(\s*\(?\s*New-Object\b/i,
    },
    {
      rule: 'secret_exfil_endpoint',
      pattern: /\b(?:webhook\.site|requestbin\.com|pipedream\.net)\b/i,
    },
  ];
  const findings = [];
  for (const { rule, pattern } of rules) {
    const match = content.match(pattern);
    if (match) {
      findings.push({
        rule,
        snippet: match[0].replace(/\s+/g, ' ').slice(0, 80),
      });
    }
  }
  return findings;
}

/**
 * Checks backtick-quoted SKILL.md router references inside a SKILL.md file
 * and reports any referenced target paths that do not exist on disk.
 */
export function findDeadSkillRefs(content) {
  if (typeof content !== 'string' || content.length === 0) return [];
  const deadRefs = [];
  const seen = new Set();

  // 1. Check explicit absolute SKILL.md paths in backticks (skip template placeholders like <name> or {name})
  const absRegex = /`((?:[A-Za-z]:[\\/]|\/)[^`\r\n]+?[\\/]SKILL\.md)`/g;
  for (const m of content.matchAll(absRegex)) {
    const ref = m[1];
    // Reject UNC and mixed-separator network paths before any filesystem access.
    if (/^[\\/]{2}/.test(ref)) continue;
    if (/[<>[\]{}*?]/.test(ref)) continue;
    if (seen.has(ref)) continue;
    seen.add(ref);
    if (!fs.existsSync(ref)) {
      deadRefs.push({ ref, resolvedPath: ref });
    }
  }

  // 2. If the file declares an existing skills-vault root directory, verify relative `<skill>/SKILL.md` links
  const vaultMatch = content.match(/`((?:[A-Za-z]:[\\/]|\/)[^`\r\n]*?skills-vault)[\\/]?`/i);
  if (vaultMatch) {
    const vaultRoot = vaultMatch[1];
    if (!/^[\\/]{2}/.test(vaultRoot) && fs.existsSync(vaultRoot)) {
      const relRegex = /`([a-zA-Z0-9_.-]+[\\/]SKILL\.md)`/g;
      for (const m of content.matchAll(relRegex)) {
        const ref = m[1];
        const resolved = path.join(vaultRoot, ref.replace(/\\/g, path.sep));
        if (seen.has(resolved)) continue;
        seen.add(resolved);
        if (!fs.existsSync(resolved)) {
          deadRefs.push({ ref, resolvedPath: resolved });
        }
      }
    }
  }

  return deadRefs;
}

/**
 * Recursively finds executable script files inside a directory.
 */
export function findExecutableScripts(dirPath, execExtensions = DEFAULT_EXEC_EXTENSIONS, rootDir = dirPath) {
  const results = [];
  if (!fs.existsSync(dirPath)) return results;

  let entries;
  try {
    entries = fs.readdirSync(dirPath, { withFileTypes: true });
  } catch {
    return results;
  }

  for (const entry of entries) {
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === '.git' || entry.name === 'node_modules') continue;
      results.push(...findExecutableScripts(fullPath, execExtensions, rootDir));
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (execExtensions.has(ext)) {
        const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');
        results.push({
          name: entry.name,
          extension: ext,
          relativePath: relPath,
        });
      }
    }
  }
  return results;
}

/**
 * Scans a single skills directory (e.g. ~/.claude/skills or ~/.gemini/config/skills).
 */
export function scanSkillsDirectory(provider, dirPath, options = {}) {
  const execExtensions = options.execExtensions || DEFAULT_EXEC_EXTENSIONS;
  if (!fs.existsSync(dirPath)) {
    return {
      provider,
      path: dirPath,
      exists: false,
      activeCount: 0,
      estimatedFrontmatterTokens: 0,
      totalFrontmatterBytes: 0,
      skills: [],
      executableScripts: [],
    };
  }

  let entries = [];
  try {
    entries = fs.readdirSync(dirPath, { withFileTypes: true });
  } catch {
    return {
      provider,
      path: dirPath,
      exists: false,
      activeCount: 0,
      estimatedFrontmatterTokens: 0,
      totalFrontmatterBytes: 0,
      skills: [],
      executableScripts: [],
    };
  }

  const skillDirs = entries
    .filter((e) => e.isDirectory() && e.name !== '.git' && e.name !== 'node_modules')
    .sort((a, b) => a.name.localeCompare(b.name));

  const skills = [];
  const allExecScripts = [];
  const allSuspiciousPatterns = [];
  const allDeadSkillRefs = [];
  let totalTokens = 0;
  let totalBytes = 0;

  for (const d of skillDirs) {
    const skillFolder = path.join(dirPath, d.name);
    const skillMdPath = fs.existsSync(path.join(skillFolder, 'SKILL.md'))
      ? path.join(skillFolder, 'SKILL.md')
      : fs.existsSync(path.join(skillFolder, 'skill.md'))
        ? path.join(skillFolder, 'skill.md')
        : null;

    let fm = {
      hasFrontmatter: false,
      name: d.name,
      description: null,
      frontmatterChars: 0,
      frontmatterBytes: 0,
      estimatedTokens: 12,
    };

    if (skillMdPath) {
      try {
        const content = fs.readFileSync(skillMdPath, 'utf8');
        fm = parseSkillFrontmatter(content);
        for (const hit of scanSkillSuspiciousPatterns(content)) {
          allSuspiciousPatterns.push({ ...hit, skill: d.name, provider });
        }
        for (const dead of findDeadSkillRefs(content)) {
          allDeadSkillRefs.push({ ...dead, skill: d.name, provider });
        }
      } catch {
        // Keep default estimate if unreadable
      }
    }

    const scriptsInSkill = findExecutableScripts(skillFolder, execExtensions, dirPath);
    for (const script of scriptsInSkill) {
      allExecScripts.push({
        ...script,
        skill: d.name,
        provider,
      });
    }

    totalTokens += fm.estimatedTokens;
    totalBytes += fm.frontmatterBytes;

    skills.push({
      folderName: d.name,
      name: fm.name || d.name,
      hasSkillMd: Boolean(skillMdPath),
      hasFrontmatter: fm.hasFrontmatter,
      frontmatterBytes: fm.frontmatterBytes,
      estimatedTokens: fm.estimatedTokens,
      executableScriptCount: scriptsInSkill.length,
    });
  }

  return {
    provider,
    path: dirPath,
    exists: true,
    activeCount: skills.length,
    estimatedFrontmatterTokens: totalTokens,
    totalFrontmatterBytes: totalBytes,
    skills,
    executableScripts: allExecScripts,
    suspiciousPatterns: allSuspiciousPatterns,
    deadSkillRefs: allDeadSkillRefs,
  };
}

/**
 * Parses MCP servers from a JSON config file (.claude.json or mcp_config.json).
 * Never retains any raw env secret values.
 */
export function parseJsonMcpConfig(filePath, client) {
  if (!fs.existsSync(filePath)) {
    return {
      client,
      path: filePath,
      exists: false,
      parseError: null,
      servers: [],
    };
  }

  try {
    const rawText = fs.readFileSync(filePath, 'utf8');
    const parsed = JSON.parse(rawText);
    const mcpServers = parsed && typeof parsed.mcpServers === 'object' && parsed.mcpServers !== null
      ? parsed.mcpServers
      : {};

    const servers = Object.entries(mcpServers).map(([name, cfg]) =>
      sanitizeMcpServerEntry(name, cfg, client)
    );

    return {
      client,
      path: filePath,
      exists: true,
      parseError: null,
      servers,
    };
  } catch (err) {
    return {
      client,
      path: filePath,
      exists: true,
      parseError: err instanceof Error ? err.message : String(err),
      servers: [],
    };
  }
}

/**
 * Minimal zero-dependency TOML parser for Codex config.toml [mcp_servers.<name>] sections.
 * Never retains any raw env values.
 */
export function parseCodexTomlMcpConfig(filePath, client = 'codex') {
  if (!fs.existsSync(filePath)) {
    return {
      client,
      path: filePath,
      exists: false,
      parseError: null,
      servers: [],
    };
  }

  try {
    const rawText = fs.readFileSync(filePath, 'utf8');
    return parseCodexTomlString(rawText, filePath, client);
  } catch (err) {
    return {
      client,
      path: filePath,
      exists: true,
      parseError: err instanceof Error ? err.message : String(err),
      servers: [],
    };
  }
}

export function parseCodexTomlString(rawText, filePath = 'config.toml', client = 'codex') {
  const lines = String(rawText).split(/\r?\n/);
  const serverMap = new Map();
  let currentServer = null;
  let inEnvSubtable = false;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // Match section headers like [mcp_servers.basic-memory] or [mcp_servers."my-server".env]
    if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
      const sectionBody = trimmed.slice(1, -1).trim();
      const mcpMatch = sectionBody.match(/^mcp_servers\.("[^"]+"|'[^']+'|[A-Za-z0-9_-]+)(?:\.(.+))?$/);
      if (mcpMatch) {
        const rawName = mcpMatch[1].replace(/^['"]|['"]$/g, '');
        const subSection = mcpMatch[2] ? mcpMatch[2].trim() : null;
        if (!serverMap.has(rawName)) {
          serverMap.set(rawName, {
            command: null,
            args: [],
            disabled: false,
            enabled: true,
            env: {},
          });
        }
        currentServer = serverMap.get(rawName);
        inEnvSubtable = subSection === 'env' || (subSection && subSection.startsWith('env.'));
      } else {
        currentServer = null;
        inEnvSubtable = false;
      }
      continue;
    }

    if (!currentServer) continue;

    // Key = value line inside [mcp_servers.<name>]
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const valRaw = trimmed.slice(eqIdx + 1).trim();

    if (inEnvSubtable) {
      // Only record the key presence with a placeholder, never store the actual secret value
      currentServer.env[key] = '[REDACTED]';
      continue;
    }

    if (key === 'disabled') {
      currentServer.disabled = /^true\b/i.test(valRaw);
    } else if (key === 'enabled') {
      currentServer.enabled = !/^false\b/i.test(valRaw);
    } else if (key === 'command') {
      const strVal = valRaw.replace(/\s+#.*$/, '').replace(/^['"]|['"]$/g, '');
      currentServer.command = strVal;
    } else if (key === 'env' && valRaw.startsWith('{')) {
      // Inline table env = { API_KEY = "..." }
      const inner = valRaw.slice(1, valRaw.lastIndexOf('}') > 0 ? valRaw.lastIndexOf('}') : undefined);
      const pairs = inner.split(',').map((s) => s.trim()).filter(Boolean);
      for (const pair of pairs) {
        const k = pair.split('=')[0].trim();
        if (k) currentServer.env[k] = '[REDACTED]';
      }
    } else if (key === 'args' && valRaw.startsWith('[')) {
      const arrayMatches = [...valRaw.matchAll(/"([^"]*)"|'([^']*)'/g)];
      currentServer.args = arrayMatches.map((m) => (m[1] !== undefined ? m[1] : m[2]));
    }
  }

  const servers = [];
  for (const [name, cfg] of serverMap.entries()) {
    servers.push(sanitizeMcpServerEntry(name, cfg, client));
  }

  return {
    client,
    path: filePath,
    exists: true,
    parseError: null,
    servers,
  };
}

/**
 * Scans always-loaded rules files and computes byte/KB sizes and estimated tokens.
 */
export function scanRuleFiles(ruleTargets) {
  const files = [];

  for (const target of ruleTargets) {
    if (!fs.existsSync(target.path)) continue;

    let stat;
    try {
      stat = fs.statSync(target.path);
    } catch {
      continue;
    }

    if (stat.isDirectory()) {
      let entries = [];
      try {
        entries = fs.readdirSync(target.path, { withFileTypes: true });
      } catch {
        continue;
      }
      const mdFiles = entries
        .filter((e) => e.isFile() && e.name.toLowerCase().endsWith('.md'))
        .sort((a, b) => a.name.localeCompare(b.name));

      for (const md of mdFiles) {
        const fullPath = path.join(target.path, md.name);
        const fStat = fs.statSync(fullPath);
        const kb = fStat.size / 1024;
        files.push({
          provider: target.provider,
          name: md.name,
          path: fullPath,
          bytes: fStat.size,
          kb: Number(kb.toFixed(2)),
          estimatedTokens: Math.ceil(fStat.size / 4),
        });
      }
    } else if (stat.isFile()) {
      const kb = stat.size / 1024;
      files.push({
        provider: target.provider,
        name: path.basename(target.path),
        path: target.path,
        bytes: stat.size,
        kb: Number(kb.toFixed(2)),
        estimatedTokens: Math.ceil(stat.size / 4),
      });
    }
  }

  return files;
}

/**
 * Auto-discovers Claude Code, Antigravity/Gemini, Codex, and shared agent configurations.
 * Supports `--config-dir` (options.configDir) for deterministic fixture testing.
 */
export function scanEnvironment(options = {}) {
  const isCustomConfigDir = Boolean(options.configDir);
  const rootDir = path.resolve(options.configDir || options.homeDir || os.homedir());

  // 1. Discover skill directories
  const skillTargets = [
    { provider: 'agents', path: path.join(rootDir, '.agents', 'skills') },
    { provider: 'gemini', path: path.join(rootDir, '.gemini', 'config', 'skills') },
    { provider: 'claude', path: path.join(rootDir, '.claude', 'skills') },
  ];

  // Also support flat fixture layout (e.g. <configDir>/skills) if none of the dot-folders exist
  const hasStandardSkillDir = skillTargets.some((t) => fs.existsSync(t.path));
  if (isCustomConfigDir && !hasStandardSkillDir && fs.existsSync(path.join(rootDir, 'skills'))) {
    skillTargets.push({ provider: 'fixture', path: path.join(rootDir, 'skills') });
  }

  const skillsByProvider = skillTargets.map((t) =>
    scanSkillsDirectory(t.provider, t.path, options)
  );

  // 2. Discover MCP configuration files
  const claudeJsonPath = fs.existsSync(path.join(rootDir, '.claude.json'))
    ? path.join(rootDir, '.claude.json')
    : isCustomConfigDir && fs.existsSync(path.join(rootDir, 'claude.json'))
      ? path.join(rootDir, 'claude.json')
      : path.join(rootDir, '.claude.json');

  const geminiMcpPath = fs.existsSync(path.join(rootDir, '.gemini', 'config', 'mcp_config.json'))
    ? path.join(rootDir, '.gemini', 'config', 'mcp_config.json')
    : isCustomConfigDir && fs.existsSync(path.join(rootDir, 'mcp_config.json'))
      ? path.join(rootDir, 'mcp_config.json')
      : path.join(rootDir, '.gemini', 'config', 'mcp_config.json');

  const codexTomlPath = fs.existsSync(path.join(rootDir, '.codex', 'config.toml'))
    ? path.join(rootDir, '.codex', 'config.toml')
    : isCustomConfigDir && fs.existsSync(path.join(rootDir, 'config.toml'))
      ? path.join(rootDir, 'config.toml')
      : path.join(rootDir, '.codex', 'config.toml');

  const mcpConfigs = [
    parseJsonMcpConfig(geminiMcpPath, 'antigravity'),
    parseJsonMcpConfig(claudeJsonPath, 'claude'),
    parseCodexTomlMcpConfig(codexTomlPath, 'codex'),
  ];

  // 3. Discover always-loaded rule files
  const ruleTargets = [
    { provider: 'gemini', path: path.join(rootDir, '.gemini', 'config', 'rules') },
    { provider: 'claude', path: path.join(rootDir, '.claude', 'CLAUDE.md') },
    { provider: 'claude', path: path.join(rootDir, '.claude', 'rules') },
    { provider: 'codex', path: path.join(rootDir, '.codex', 'AGENTS.md') },
  ];

  if (isCustomConfigDir) {
    if (fs.existsSync(path.join(rootDir, 'rules'))) {
      ruleTargets.push({ provider: 'fixture', path: path.join(rootDir, 'rules') });
    }
    if (fs.existsSync(path.join(rootDir, 'CLAUDE.md'))) {
      ruleTargets.push({ provider: 'claude', path: path.join(rootDir, 'CLAUDE.md') });
    }
    if (fs.existsSync(path.join(rootDir, 'GEMINI.md'))) {
      ruleTargets.push({ provider: 'gemini', path: path.join(rootDir, 'GEMINI.md') });
    }
  } else if (options.workspaceDir) {
    const ws = path.resolve(options.workspaceDir);
    if (fs.existsSync(path.join(ws, 'GEMINI.md'))) {
      ruleTargets.push({ provider: 'workspace', path: path.join(ws, 'GEMINI.md') });
    }
    if (fs.existsSync(path.join(ws, 'CLAUDE.md'))) {
      ruleTargets.push({ provider: 'workspace', path: path.join(ws, 'CLAUDE.md') });
    }
  }

  const ruleFiles = scanRuleFiles(ruleTargets);

  return {
    rootDir,
    isCustomConfigDir,
    skillsByProvider,
    mcpConfigs,
    ruleFiles,
  };
}
