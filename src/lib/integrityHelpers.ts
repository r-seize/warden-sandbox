import * as path from 'node:path';
import * as fs from 'node:fs';
import { parseYarnLockfile, parsePnpmLockfile, LockfileIntegrityEntry, LockfileKind } from '../analyzer/lockfileParsers';

export const DEFAULT_TRUSTED_REGISTRIES = [
  'https://registry.npmjs.org/',
  'https://registry.yarnpkg.com/',
];

export interface IntegrityIssue {
  package: string;
  issue: string;
}

/** Locate the lockfile to check, preferring an explicit `--lockfile` choice. */
export function findIntegrityLockfile(
  projectDir: string,
  forced: string | undefined,
): { kind: LockfileKind; path: string } | null {
  const npmPath    = fs.existsSync(path.join(projectDir, 'package-lock.json'))
    ? path.join(projectDir, 'package-lock.json')
    : path.join(projectDir, 'node_modules', '.package-lock.json');
  const pnpmPath   = path.join(projectDir, 'pnpm-lock.yaml');
  const yarnPath   = path.join(projectDir, 'yarn.lock');

  if (forced === 'npm') return fs.existsSync(npmPath) ? { kind: 'npm', path: npmPath } : null;
  if (forced === 'pnpm') return fs.existsSync(pnpmPath) ? { kind: 'pnpm', path: pnpmPath } : null;
  if (forced === 'yarn') return fs.existsSync(yarnPath) ? { kind: 'yarn', path: yarnPath } : null;

  // auto: prefer whichever lockfile actually exists, npm first (most common).
  if (fs.existsSync(npmPath)) return { kind: 'npm', path: npmPath };
  if (fs.existsSync(pnpmPath)) return { kind: 'pnpm', path: pnpmPath };
  if (fs.existsSync(yarnPath)) return { kind: 'yarn', path: yarnPath };
  return null;
}

export function readIntegrityEntries(lockfile: { kind: LockfileKind; path: string }): LockfileIntegrityEntry[] {
  const raw = fs.readFileSync(lockfile.path, 'utf8');

  if (lockfile.kind === 'yarn') return parseYarnLockfile(raw);
  if (lockfile.kind === 'pnpm') return parsePnpmLockfile(raw);

  // npm: package-lock.json (JSON, lockfileVersion 1 "dependencies" or 2/3 "packages")
  const pkgLock = JSON.parse(raw) as {
    packages?: Record<string, { version?: string; resolved?: string; integrity?: string }>;
    dependencies?: Record<string, { version?: string; resolved?: string; integrity?: string }>;
  };
  if (pkgLock.packages) {
    return Object.entries(pkgLock.packages)
      .filter(([k]) => k.startsWith('node_modules/') && !k.slice(13).includes('node_modules/'))
      .map(([k, meta]) => ({ name: k.replace(/^node_modules\//, ''), ...meta }));
  }
  return Object.entries(pkgLock.dependencies ?? {}).map(([name, meta]) => ({ name, ...meta }));
}
