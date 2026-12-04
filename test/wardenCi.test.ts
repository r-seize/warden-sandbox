import { describe, it, expect, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const PROJECT_ROOT    = path.resolve(__dirname, '..');
const CLI             = path.join(PROJECT_ROOT, 'dist', 'cli.js');

const tmpDirs: string[] = [];

function makeProject(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'warden-ci-test-'));
  tmpDirs.push(dir);
  return dir;
}

function warden(dir: string, args: string[]) {
  const result = spawnSync('node', [CLI, ...args], { cwd: dir, encoding: 'utf8', timeout: 20_000 });
  return { stdout: result.stdout ?? '', stderr: result.stderr ?? '', code: result.status ?? 1 };
}

function writePackage(nodeModulesDir: string, name: string, version: string, source = 'module.exports = {};\n') {
  const dir = path.join(nodeModulesDir, name);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name, version }));
  fs.writeFileSync(path.join(dir, 'index.js'), source);
}

function writePackageLock(dir: string, packages: Record<string, { version: string }>) {
  const lockPackages: Record<string, unknown> = { '': { name: 'ci-test' } };
  for (const [name, meta] of Object.entries(packages)) {
    lockPackages[`node_modules/${name}`] = {
      version: meta.version,
      resolved: `https://registry.npmjs.org/${name}/-/${name}-${meta.version}.tgz`,
      integrity: 'sha512-' + 'a'.repeat(86) + '==',
    };
  }
  fs.writeFileSync(path.join(dir, 'package-lock.json'), JSON.stringify({
    name: 'ci-test',
    lockfileVersion: 3,
    packages: lockPackages,
  }));
}

function git(dir: string, args: string[]) {
  return spawnSync('git', args, { cwd: dir, encoding: 'utf8' });
}

function initGitRepo(dir: string) {
  git(dir, ['init', '-q']);
  git(dir, ['config', 'user.email', 'test@test.com']);
  git(dir, ['config', 'user.name', 'Test']);
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe('warden ci', () => {
  it('passes (exit 0) when integrity and verify are both clean', () => {
    const dir    = makeProject();
    const nm     = path.join(dir, 'node_modules');
    writePackage(nm, 'clean-pkg', '1.0.0');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'ci-test' }));
    writePackageLock(dir, { 'clean-pkg': { version: '1.0.0' } });

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);
    expect(warden(dir, ['approve', '--all']).code).toBe(0);

    const result = warden(dir, ['ci']);
    expect(result.stdout).toContain('CI gate passed');
    expect(result.code).toBe(0);
  });

  it('fails (exit 1) when a package is not in the lockfile', () => {
    const dir    = makeProject();
    const nm     = path.join(dir, 'node_modules');
    writePackage(nm, 'clean-pkg', '1.0.0');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'ci-test' }));
    writePackageLock(dir, { 'clean-pkg': { version: '1.0.0' } });

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);
    expect(warden(dir, ['approve', '--all']).code).toBe(0);

    // A package appears after the lockfile was committed/approved.
    writePackage(nm, 'surprise-pkg', '1.0.0');

    const result = warden(dir, ['ci']);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain('CI gate failed');
    expect(result.stdout).toContain('surprise-pkg');
  });

  it('reports a machine-readable JSON summary with --json', () => {
    const dir    = makeProject();
    const nm     = path.join(dir, 'node_modules');
    writePackage(nm, 'clean-pkg', '1.0.0');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'ci-test' }));
    writePackageLock(dir, { 'clean-pkg': { version: '1.0.0' } });

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);
    expect(warden(dir, ['approve', '--all']).code).toBe(0);

    const result    = warden(dir, ['ci', '--json']);
    const parsed     = JSON.parse(result.stdout) as {
      ok: boolean;
      integrity: { ok: boolean; checked: number } | null;
      verify: { ok: boolean; violations: string[] };
      audit: { total: number; highRisk: number } | null;
    };

    expect(parsed.ok).toBe(true);
    expect(parsed.integrity?.ok).toBe(true);
    expect(parsed.verify.ok).toBe(true);
    expect(parsed.audit?.total).toBe(1);
  });

  it('skips the integrity check gracefully when there is no package-lock.json', () => {
    const dir    = makeProject();
    const nm     = path.join(dir, 'node_modules');
    writePackage(nm, 'clean-pkg', '1.0.0');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'ci-test' }));
    // No package-lock.json — simulates a pnpm/yarn project.

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);
    expect(warden(dir, ['approve', '--all']).code).toBe(0);

    const result    = warden(dir, ['ci', '--json']);
    const parsed     = JSON.parse(result.stdout) as { ok: boolean; integrity: unknown };

    expect(parsed.integrity).toBeNull();
    expect(parsed.ok).toBe(true);
    expect(result.code).toBe(0);
  });

  it('--strict fails on a declared life-cycle script that is otherwise allowed', () => {
    const dir    = makeProject();
    const nm     = path.join(dir, 'node_modules');
    const pkgDir = path.join(nm, 'scripted-pkg');
    fs.mkdirSync(pkgDir, { recursive: true });
    fs.writeFileSync(path.join(pkgDir, 'package.json'), JSON.stringify({
      name: 'scripted-pkg',
      version: '1.0.0',
      scripts: { postinstall: 'echo done' },
    }));
    fs.writeFileSync(path.join(pkgDir, 'index.js'), 'module.exports = {};\n');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'ci-test' }));
    writePackageLock(dir, { 'scripted-pkg': { version: '1.0.0' } });

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);
    expect(warden(dir, ['approve', '--all']).code).toBe(0);

    const plain = warden(dir, ['ci']);
    expect(plain.code).toBe(0);

    const strict = warden(dir, ['ci', '--strict']);
    expect(strict.code).toBe(1);
    expect(strict.stdout).toContain('scripted-pkg');

    const strictJson = JSON.parse(warden(dir, ['ci', '--strict', '--json']).stdout) as {
      ok: boolean;
      strict: { ok: boolean; violations: string[] } | null;
    };
    expect(strictJson.ok).toBe(false);
    expect(strictJson.strict?.violations.length).toBe(1);
  });

  it('--fail-on native fails on a native addon that passes the default gate', () => {
    const dir    = makeProject();
    const nm     = path.join(dir, 'node_modules');
    writePackage(nm, 'native-pkg', '1.0.0');
    fs.writeFileSync(path.join(nm, 'native-pkg', 'binding.node'), '');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'ci-test' }));

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);
    expect(warden(dir, ['approve', '--all']).code).toBe(0);

    const plain = warden(dir, ['ci']);
    expect(plain.code).toBe(0); // native addons are tolerated by default

    const gated = warden(dir, ['ci', '--fail-on', 'native']);
    expect(gated.code).toBe(1);
    expect(gated.stdout).toContain('native-pkg');
  });

  it('rejects an unknown --fail-on check', () => {
    const dir    = makeProject();
    const nm     = path.join(dir, 'node_modules');
    writePackage(nm, 'clean-pkg', '1.0.0');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'ci-test' }));

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);

    const result = warden(dir, ['ci', '--fail-on', 'not-a-real-check']);
    expect(result.code).toBe(2);
    expect(result.stdout + result.stderr).toContain('Unknown --fail-on check');
  });

  it('--baseline is purely informational without --fail-on (drift does not fail the gate)', () => {
    const dir    = makeProject();
    const nm     = path.join(dir, 'node_modules');
    writePackage(nm, 'clean-pkg', '1.0.0');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'ci-test' }));
    initGitRepo(dir);

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);
    expect(warden(dir, ['approve', '--all']).code).toBe(0);
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-q', '-m', 'baseline']);
    git(dir, ['tag', 'baseline-tag']);

    // A new, never-reviewed package appears after the baseline.
    writePackage(nm, 'native-pkg', '1.0.0');
    fs.writeFileSync(path.join(nm, 'native-pkg', 'binding.node'), '');
    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);

    const result = warden(dir, ['ci', '--baseline', 'baseline-tag']);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain('baseline    ok');
  });

  it('--baseline combined with --fail-on only flags what is new since the baseline', () => {
    const dir    = makeProject();
    const nm     = path.join(dir, 'node_modules');
    writePackage(nm, 'native-pkg', '1.0.0');
    fs.writeFileSync(path.join(nm, 'native-pkg', 'binding.node'), '');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'ci-test' }));
    initGitRepo(dir);

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);
    expect(warden(dir, ['approve', '--all']).code).toBe(0);
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-q', '-m', 'baseline with pre-existing native addon']);
    git(dir, ['tag', 'baseline-tag']);

    // Nothing changes — native-pkg was already present at the baseline.
    const unchanged = warden(dir, ['ci', '--baseline', 'baseline-tag', '--fail-on', 'native']);
    expect(unchanged.code).toBe(0);

    // But the plain gate without --baseline still catches it, since it's a standing condition.
    const plainGated = warden(dir, ['ci', '--fail-on', 'native']);
    expect(plainGated.code).toBe(1);
  });

  it('reports a JSON summary for --fail-on and --baseline', () => {
    const dir    = makeProject();
    const nm     = path.join(dir, 'node_modules');
    writePackage(nm, 'clean-pkg', '1.0.0');
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'ci-test' }));
    initGitRepo(dir);

    expect(warden(dir, ['scan', '--no-progress']).code).toBe(0);
    expect(warden(dir, ['approve', '--all']).code).toBe(0);
    git(dir, ['add', '-A']);
    git(dir, ['commit', '-q', '-m', 'baseline']);
    git(dir, ['tag', 'baseline-tag']);

    const result    = warden(dir, ['ci', '--fail-on', 'typosquat', '--baseline', 'baseline-tag', '--json']);
    const parsed    = JSON.parse(result.stdout) as {
      ok: boolean;
      failOn: { checks: string[]; ok: boolean; violations: string[] } | null;
      baseline: { ref: string; ok: boolean; violations: string[] } | null;
    };

    expect(parsed.ok).toBe(true);
    expect(parsed.failOn?.checks).toEqual(['typosquat']);
    expect(parsed.baseline?.ref).toBe('baseline-tag');
  });
});
