import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { VERSION } from '../bin/mcp-diet.mjs';
import { sanitizeArgs, redactSecretString, findDeadSkillRefs } from '../src/scanner.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));

test('QC: CLI version matches package metadata', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  assert.equal(VERSION, pkg.version);
  const result = spawnSync(process.execPath, [path.join(root, 'bin/mcp-diet.mjs'), '--version'], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim(), pkg.version);
});

test('QC: CLI executes through a symlinked installation', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-diet-link-'));
  const link = path.join(dir, 'installed');
  try {
    // Junctions require no Windows symlink privilege and also resolve via realpath.
    fs.symlinkSync(root, link, process.platform === 'win32' ? 'junction' : 'dir');
    const result = spawnSync(process.execPath, [path.join(link, 'bin/mcp-diet.mjs'), '--version'], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), VERSION);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('QC: authorization header arguments never expose credentials', () => {
  assert.deepEqual(sanitizeArgs([
    '--header', 'Authorization: Bearer audit-secret',
    '-H', 'authorization: Basic audit-basic',
    '--header=Authorization: Bearer audit-inline',
    '--header', 'Accept: application/json',
  ]), [
    '--header', '[REDACTED]',
    '-H', '[REDACTED]',
    '--header=[REDACTED]',
    '--header', 'Accept: application/json',
  ]);
});

test('QC: URL query credentials are redacted while ordinary parameters survive', () => {
  for (const key of ['api_key', 'api-key', 'token', 'access_token', 'refresh_token', 'TOKEN']) {
    const raw = `https://example.test/mcp?${key}=audit-secret&mode=read&token=second-secret#info`;
    const expected = `https://example.test/mcp?${key}=[REDACTED]&mode=read&token=[REDACTED]#info`;
    assert.equal(redactSecretString(raw), expected);
    assert.deepEqual(sanitizeArgs([raw]), [expected]);
  }
});

test('QC: UNC skill references and vault roots never reach existsSync', (t) => {
  const checked = [];
  t.mock.method(fs, 'existsSync', (candidate) => {
    checked.push(candidate);
    return false;
  });
  for (const prefix of ['//host', '\\\\host', '/\\host', '\\/host']) {
    findDeadSkillRefs('`' + prefix + '/share/SKILL.md`');
    findDeadSkillRefs('`' + prefix + '/skills-vault` and `example/SKILL.md`');
  }
  assert.deepEqual(checked, []);
  findDeadSkillRefs('`/local/example/SKILL.md`');
  assert.deepEqual(checked, ['/local/example/SKILL.md']);
});
