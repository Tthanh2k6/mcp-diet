# mcp-diet

Zero-dependency Node.js CLI that audits session-start context overhead across Claude Code, Antigravity/Gemini, Codex, and `~/.agents`.

Coding agents load active skill frontmatter, enabled MCP tool schemas, and global rule files into the context window before you send your first prompt. `mcp-diet` measures this startup footprint locally, flags duplicate MCP categories (such as running `playwright`, `chrome-devtools`, and `turbo-browser` at the same time), checks rule file sizes, and lists executable scripts inside active skill folders.

## Features

- Auto-discovers local configs for Claude Code (`~/.claude.json`, `~/.claude/skills`, `~/.claude/CLAUDE.md`), Antigravity/Gemini (`~/.gemini/config/mcp_config.json`, `~/.gemini/config/skills`, `~/.gemini/config/rules`), Codex (`~/.codex/config.toml`), and `~/.agents/skills`.
- Counts active skills per agent and estimates YAML frontmatter token cost loaded at session start.
- Compares enabled vs. disabled MCP servers and warns on duplicate category overlaps (browser, database, search, memory, git, desktop).
- Measures always-loaded rule files in KB and estimated tokens against a configurable threshold (default `15 KB`).
- Scans active skill directories for executable script files (`.ps1`, `.sh`, `.bat`, `.cmd`, `.exe`, `.vbs`) to help audit trust boundaries and prompt-injection surfaces.
- Strips all `env` values and masks credential arguments (`--token`, `--api-key`, PATs, database URLs) during scanning so secrets never appear in terminal or JSON output.
- Supports `--strict` (exit code `1` on warnings) and `--json` for CI pipelines or session-start drift checks.

## Requirements

- Node.js 20 or newer (zero external dependencies).

## Usage

Run an immediate audit without installing:

```bash
npx mcp-diet audit
```

Or run from a local clone:

```bash
node bin/mcp-diet.mjs audit
```

### CLI Options

```text
Usage:
  mcp-diet audit [options]

Options:
  --json                  Output structured JSON report
  --strict                Exit with code 1 when any warnings are detected
  --fail-on-scripts       Treat executable scripts inside skill folders as strict warnings
  --skills-max <number>   Max active skills per agent before warning (default: 16)
  --rules-max-kb <number> Max size in KB per always-loaded rule file (default: 15)
  --config-dir <path>     Override root home/config directory (for deterministic testing)
  --workspace-dir <path>  Optional workspace directory to scan for local CLAUDE.md / GEMINI.md
  -h, --help              Show help text
  -v, --version           Show version number
```

## Example Output

```text
$ node bin/mcp-diet.mjs audit
=== 1. ACTIVE SKILLS (Target <= 16 per agent) ===
  agents     :  14 skills  (~1265 frontmatter tokens  ) [OK]
    [SEC NOTE] 1 executable script(s) inside agents skills: [systematic-debugging/find-polluter.sh]
  gemini     :  14 skills  (~1265 frontmatter tokens  ) [OK]
    [SEC NOTE] 1 executable script(s) inside gemini skills: [systematic-debugging/find-polluter.sh]
  claude     :  16 skills  (~1289 frontmatter tokens  ) [OK]
    [SEC NOTE] 9 executable script(s) inside claude skills: [systematic-debugging/find-polluter.sh, synced/contact_sheet.sh, synced/ref_frames.sh, synced/samples.sh, synced/style_board.sh]

=== 2. MCP SERVERS & CATEGORY OVERLAPS ===
  antigravity: active=[turbo-browser, basic-memory] | disabled=[blender, chrome-devtools, n8n-mcp, playwright]
  claude     : active=[workspace-mcp, turbo-browser, basic-memory]
  codex      : active=[basic-memory]
  MCP Footprint: ~14382 est. active schema tokens (6 enabled, 4 disabled saving ~40700 tokens)

=== 3. ALWAYS-LOADED RULES FILES (Target <= 15 KB per file) ===
   16.5 KB  [WARN: >15KB ]  C:\Users\dev\.gemini\config\rules\huong-dan-toan-cuc-tu-claude.md (~4226 tokens)
    7.8 KB  [OK          ]  C:\Users\dev\.gemini\config\rules\model-effort-selection.md (~2004 tokens)
   17.2 KB  [WARN: >15KB ]  C:\Users\dev\.claude\CLAUDE.md (~4407 tokens)
  TOTAL RULES: 41.5 KB (~10637 est. tokens if all loaded)

=== SUMMARY ===
  Estimated session-start context footprint: ~28838 tokens
  Trust-boundary script notes: 3 provider(s) with executable scripts in skills
  [!] huong-dan-toan-cuc-tu-claude.md is 16.5 KB (exceeds 15 KB limit, ~4226 tokens)
  [!] CLAUDE.md is 17.2 KB (exceeds 15 KB limit, ~4407 tokens)
```

## Session-Start Drift Check / CI

Use `--strict` to fail when active skills exceed `--skills-max`, rule files exceed `--rules-max-kb`, or multiple MCP servers in the same category are enabled simultaneously:

```bash
npx mcp-diet audit --strict --skills-max 16 --rules-max-kb 15
```

Add `--fail-on-scripts` if you also want the check to exit non-zero whenever an active skill directory contains shell or batch scripts:

```bash
npx mcp-diet audit --strict --fail-on-scripts
```

## Secret Safety

`mcp-diet` never executes MCP servers or prints environment variable values. Any `env` blocks in `.claude.json`, `mcp_config.json`, or `config.toml` are dropped during parsing, and only the count of configured keys (`envKeyCount`) is recorded. Sensitive command-line arguments (`--api-key`, `--token`, connection strings, and common token prefixes) are replaced with `[REDACTED]`.

## Running Tests

```bash
npm test
```

## License

MIT
