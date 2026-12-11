#!/usr/bin/env node
import { readFileSync, realpathSync } from 'node:fs';
import { scanEnvironment } from '../src/scanner.mjs';
import { analyzeScanResult, DEFAULT_SKILLS_MAX, DEFAULT_RULES_MAX_KB } from '../src/analyzer.mjs';
import { formatTextReport, formatJsonReport } from '../src/reporter.mjs';

export const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

export function getHelpText() {
  return `mcp-diet v${VERSION}
Audit MCP server token footprint, active skill frontmatter bloat, duplicate tool categories, and always-loaded rule files.

Usage:
  mcp-diet audit [options]

Commands:
  audit                   Scan Claude Code, Antigravity/Gemini, Codex, and ~/.agents configs (default)

Options:
  --json                  Output structured JSON report
  --strict                Exit with code 1 when any warnings are detected
  --fail-on-scripts       Treat executable scripts inside skill folders as strict warnings
  --skills-max <number>   Max active skills per agent before warning (default: ${DEFAULT_SKILLS_MAX})
  --rules-max-kb <number> Max size in KB per always-loaded rule file (default: ${DEFAULT_RULES_MAX_KB})
  --config-dir <path>     Override root home/config directory (for deterministic testing or custom roots)
  --workspace-dir <path>  Optional workspace directory to scan for local CLAUDE.md / GEMINI.md
  -h, --help              Show this help text
  -v, --version           Show version number
`;
}

export function parseCliArgs(argv = []) {
  const opts = {
    command: 'audit',
    json: false,
    strict: false,
    failOnScripts: false,
    skillsMax: DEFAULT_SKILLS_MAX,
    rulesMaxKb: DEFAULT_RULES_MAX_KB,
    configDir: null,
    workspaceDir: null,
    help: false,
    version: false,
    error: null,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '-v' || arg === '--version') {
      opts.version = true;
    } else if (arg === 'audit') {
      opts.command = 'audit';
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--strict') {
      opts.strict = true;
    } else if (arg === '--fail-on-scripts') {
      opts.failOnScripts = true;
    } else if (arg === '--skills-max') {
      const next = argv[++i];
      const val = Number(next);
      if (!next || !Number.isFinite(val) || val < 0) {
        opts.error = `Invalid --skills-max value: ${next ?? '(missing)'}`;
      } else {
        opts.skillsMax = val;
      }
    } else if (arg.startsWith('--skills-max=')) {
      const val = Number(arg.slice('--skills-max='.length));
      if (!Number.isFinite(val) || val < 0) {
        opts.error = `Invalid --skills-max value: ${arg}`;
      } else {
        opts.skillsMax = val;
      }
    } else if (arg === '--rules-max-kb') {
      const next = argv[++i];
      const val = Number(next);
      if (!next || !Number.isFinite(val) || val <= 0) {
        opts.error = `Invalid --rules-max-kb value: ${next ?? '(missing)'}`;
      } else {
        opts.rulesMaxKb = val;
      }
    } else if (arg.startsWith('--rules-max-kb=')) {
      const val = Number(arg.slice('--rules-max-kb='.length));
      if (!Number.isFinite(val) || val <= 0) {
        opts.error = `Invalid --rules-max-kb value: ${arg}`;
      } else {
        opts.rulesMaxKb = val;
      }
    } else if (arg === '--config-dir') {
      const next = argv[++i];
      if (!next) {
        opts.error = 'Missing path for --config-dir';
      } else {
        opts.configDir = next;
      }
    } else if (arg.startsWith('--config-dir=')) {
      opts.configDir = arg.slice('--config-dir='.length);
    } else if (arg === '--workspace-dir') {
      const next = argv[++i];
      if (!next) {
        opts.error = 'Missing path for --workspace-dir';
      } else {
        opts.workspaceDir = next;
      }
    } else if (arg.startsWith('--workspace-dir=')) {
      opts.workspaceDir = arg.slice('--workspace-dir='.length);
    } else if (arg.startsWith('-')) {
      opts.error = `Unknown option: ${arg}`;
    } else {
      opts.error = `Unknown command: ${arg}`;
    }
  }

  return opts;
}

export function runCli(argv = process.argv.slice(2), io = { stdout: console.log, stderr: console.error }) {
  const opts = parseCliArgs(argv);

  if (opts.help) {
    io.stdout(getHelpText());
    return { exitCode: 0, analysis: null };
  }

  if (opts.version) {
    io.stdout(VERSION);
    return { exitCode: 0, analysis: null };
  }

  if (opts.error) {
    io.stderr(`Error: ${opts.error}\nRun "mcp-diet --help" for usage.`);
    return { exitCode: 2, analysis: null };
  }

  const scanResult = scanEnvironment({
    configDir: opts.configDir,
    workspaceDir: opts.workspaceDir,
  });

  const analysis = analyzeScanResult(scanResult, {
    skillsMax: opts.skillsMax,
    rulesMaxKb: opts.rulesMaxKb,
    failOnScripts: opts.failOnScripts,
  });

  if (opts.json) {
    io.stdout(formatJsonReport(analysis));
  } else {
    io.stdout(formatTextReport(analysis));
  }

  const exitCode = opts.strict && analysis.warnings.length > 0 ? 1 : 0;
  return { exitCode, analysis };
}

// Node resolves the module URL, but argv can still point at an npm bin symlink.
let isMain = false;
if (process.argv[1]) {
  try {
    isMain = realpathSync(new URL(import.meta.url)) === realpathSync(process.argv[1]);
  } catch {
    // Importing the CLI must also work when argv[1] is not an existing file.
  }
}
if (isMain) {
  const { exitCode } = runCli();
  process.exitCode = exitCode;
}
