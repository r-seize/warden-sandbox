import { describe, it, expect, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const PROJECT_ROOT    = path.resolve(__dirname, '..');
const CLI             = path.join(PROJECT_ROOT, 'dist', 'cli.js');

const tmpDirs: string[] = [];

function makeProject(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'warden-probe-test-'));
  tmpDirs.push(dir);
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'probe-test' }));
  return dir;
}

function warden(dir: string, args: string[]) {
  const result = spawnSync('node', [CLI, ...args], { cwd: dir, encoding: 'utf8', timeout: 20_000 });
  return { stdout: result.stdout ?? '', stderr: result.stderr ?? '', output: (result.stdout ?? '') + (result.stderr ?? ''), code: result.status ?? 1 };
}

function writePackage(dir: string, name: string, version: string, main: string, source: string) {
  const pkgDir = path.join(dir, 'node_modules', name);
  fs.mkdirSync(pkgDir, { recursive: true });
  fs.writeFileSync(path.join(pkgDir, 'package.json'), JSON.stringify({ name, version, main }));
  fs.writeFileSync(path.join(pkgDir, main), source);
}

afterEach(() => {
  while (tmpDirs.length > 0) fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
});

describe('warden probe', () => {
  it('observes a capability the static scanner cannot resolve (require() of a function-call result)', () => {
    const dir = makeProject();
    writePackage(dir, 'evasive-pkg', '1.0.0', 'index.js', [
      "function pick() { return 'http'; }",
      'const http = require(pick());',
      'module.exports = { http };',
    ].join('\n'));

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);
    const scanned = JSON.parse(fs.readFileSync(path.join(dir, 'warden.lock.json'), 'utf8'));
    // Confirms the premise: the static scan genuinely sees nothing here.
    expect(scanned.packages['evasive-pkg@1.0.0'].capabilities).toEqual([]);

    const result = warden(dir, ['probe', 'evasive-pkg']);
    expect(result.code).toBe(1); // undeclared capability observed
    expect(result.stdout).toContain('network');

    const after = JSON.parse(fs.readFileSync(path.join(dir, 'warden.lock.json'), 'utf8'));
    const entry   = after.packages['evasive-pkg@1.0.0'];
    expect(entry.observedCapabilities).toEqual(['network']);
    expect(entry.status).toBe('pending-review');
    expect(entry.note).toContain('warden probe observed');
  });

  it('does not flag a package whose observed capabilities match the static scan', () => {
    const dir = makeProject();
    writePackage(dir, 'clean-pkg', '1.0.0', 'index.js', 'module.exports = {};\n');

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);
    expect(warden(dir, ['approve', '--all']).code).toBe(0);

    const result = warden(dir, ['probe', 'clean-pkg']);
    expect(result.code).toBe(0);

    const after = JSON.parse(fs.readFileSync(path.join(dir, 'warden.lock.json'), 'utf8'));
    expect(after.packages['clean-pkg@1.0.0'].status).toBe('approved'); // unchanged
  });

  it('--enforce blocks on the first observed violation', () => {
    const dir = makeProject();
    writePackage(dir, 'evasive-pkg', '1.0.0', 'index.js', [
      "function pick() { return 'http'; }",
      'require(pick());',
      "console.log('SHOULD_NOT_PRINT');",
    ].join('\n'));

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);

    const result = warden(dir, ['probe', 'evasive-pkg', '--enforce']);
    expect(result.code).toBe(1);
    expect(result.output).not.toContain('SHOULD_NOT_PRINT');
  });

  it('reports a package with no resolvable entry point without crashing', () => {
    const dir = makeProject();
    const pkgDir = path.join(dir, 'node_modules', 'broken-pkg');
    fs.mkdirSync(pkgDir, { recursive: true });
    fs.writeFileSync(path.join(pkgDir, 'package.json'), 'not valid json');

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);

    const result = warden(dir, ['probe', 'broken-pkg', '--json']);
    const parsed    = JSON.parse(result.stdout) as { name: string; resolvable: boolean; error?: string };
    expect(parsed.resolvable).toBe(false);
    expect(parsed.error).toBeTruthy();
  });

  it('--all probes every package and aggregates JSON results', () => {
    const dir = makeProject();
    writePackage(dir, 'clean-pkg', '1.0.0', 'index.js', 'module.exports = {};\n');
    writePackage(dir, 'evasive-pkg', '1.0.0', 'index.js', [
      "function pick() { return 'http'; }",
      'require(pick());',
    ].join('\n'));

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);

    const result    = warden(dir, ['probe', '--all', '--json']);
    const parsed    = JSON.parse(result.stdout) as { outcomes: Array<{ name: string; observedCapabilities: string[] }>; lockfileUpdated: boolean };

    expect(parsed.outcomes.map(o => o.name).sort()).toEqual(['clean-pkg', 'evasive-pkg']);
    const evasive = parsed.outcomes.find(o => o.name === 'evasive-pkg');
    expect(evasive?.observedCapabilities).toEqual(['network']);
    expect(parsed.lockfileUpdated).toBe(true);
  });

  it('errors when neither a package name nor --all is given', () => {
    const dir = makeProject();
    writePackage(dir, 'clean-pkg', '1.0.0', 'index.js', 'module.exports = {};\n');
    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);

    const result = warden(dir, ['probe']);
    expect(result.code).toBe(2);
  });
});
