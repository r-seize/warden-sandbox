import { spawnSync } from 'node:child_process';
import { LockfileData, LOCKFILE_NAME } from '../policy/lockfile';
import { DiffSummary } from '../policy/policyDiff';

export interface CiIntegrityResult { checked: number; issues: Array<{ package: string; issue: string }>; }
export interface CiVerifyResult { ok: boolean; violations: string[]; }
export interface CiAuditResult {
  total: number;
  byCapability: Record<string, string[]>;
  lifecycleScriptPackages: string[];
  unsandboxedPackages: string[];
  typosquatPackages: string[];
  evasionPackages: string[];
  unanalyzablePackages: string[];
}

export const CI_HIGH_RISK_CAPS = new Set(['network', 'process-spawn', 'dynamic-code', 'native-binding']);

/** Valid `--fail-on` check names, and which `CiAuditResult` list each one reads from
 *  (the lockfile as committed — same source `warden audit` already reports on). */
export const CI_FAIL_ON_CHECKS = ['new-capability', 'lifecycle-script', 'typosquat', 'unanalyzable', 'native'] as const;
export type CiFailOnCheck = typeof CI_FAIL_ON_CHECKS[number];

export const CI_AUDIT_LIST_BY_CHECK: Record<Exclude<CiFailOnCheck, 'new-capability'>, keyof CiAuditResult> = {
  'lifecycle-script': 'lifecycleScriptPackages',
  'typosquat': 'typosquatPackages',
  'unanalyzable': 'unanalyzablePackages',
  'native': 'unsandboxedPackages',
};

/** Read `warden.lock.json` as it was committed at a given git ref (tag/commit/branch). */
export function readLockfileAtRef(projectDir: string, ref: string): LockfileData | null {
  if (ref.startsWith('-')) return null; // reject anything that could be parsed as a git-show flag
  const result = spawnSync('git', ['show', `${ref}:${LOCKFILE_NAME}`], { cwd: projectDir, encoding: 'utf8' });
  if (result.status !== 0 || !result.stdout) return null;
  try {
    return JSON.parse(result.stdout) as LockfileData;
  } catch {
    return null;
  }
}

/** Violations found by comparing the current committed lockfile against a baseline ref —
 *  only NEW occurrences of a `--fail-on` category count; anything already present at the
 *  baseline is assumed already reviewed and isn't re-flagged just for existing. */
export function collectBaselineViolations(diff: DiffSummary, failOn: Set<CiFailOnCheck>): string[] {
  const violations: string[] = [];
  for (const d of diff.diffs) {
    if (d.kind === 'unchanged' || d.kind === 'removed-package') continue;

    if (failOn.has('new-capability') && d.addedCapabilities.length > 0) {
      violations.push(`${d.key}: new capabilities since baseline: ${d.addedCapabilities.join(', ')}`);
    }
    if (failOn.has('typosquat') && d.typosquatOf) {
      violations.push(`${d.key}: typosquat of "${d.typosquatOf}" since baseline`);
    }
    if (failOn.has('lifecycle-script') && d.newLifecycleScripts.length > 0) {
      violations.push(`${d.key}: new life-cycle script(s) since baseline: ${d.newLifecycleScripts.join(', ')}`);
    }
    if (failOn.has('native') && d.newPolicy?.status === 'unsandboxed' && d.oldPolicy?.status !== 'unsandboxed') {
      violations.push(`${d.key}: became a native addon since baseline`);
    }
    if (failOn.has('unanalyzable') && d.newPolicy?.unanalyzable && !d.oldPolicy?.unanalyzable) {
      violations.push(`${d.key}: became unanalyzable since baseline`);
    }
  }
  return violations;
}
