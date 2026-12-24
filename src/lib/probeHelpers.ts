import * as path from 'node:path';
import * as fs from 'node:fs';
import type { Capability } from '../analyzer/capabilityMap';
import { LockfileData } from '../policy/lockfile';
import { executeUnderWarden } from './execContext';

/** Resolve a package's real entry file from its node_modules directory, the way Node itself would. */
export function resolvePackageEntryFile(nodeModulesDir: string, pkgName: string): string | null {
  const pkgDir = pkgName.startsWith('@')
    ? path.join(nodeModulesDir, ...pkgName.split('/'))
    : path.join(nodeModulesDir, pkgName);
  if (!fs.existsSync(pkgDir)) return null;
  try {
    return require.resolve(pkgDir);
  } catch {
    return null;
  }
}

export interface ProbeOutcome {
  name: string;
  resolvable: boolean;
  error?: string;
  observedCapabilities: Capability[];
  violations: Array<{ pkg: string; cap: string; api: string }>;
}

/**
 * Load one package's real entry point under Warden's hooks and record which
 * capabilities actually fire — a runtime sample of what the AST scanner might
 * have missed (a dynamic `require(variable)`, runtime string-building, light
 * obfuscation), not a full-coverage guarantee: only the code paths this one
 * load actually executes are observed.
 */
export async function probeOnePackage(
  projectDir: string,
  pkgName: string,
  lockfile: LockfileData,
  enforce: boolean,
  timeoutMs: number,
): Promise<ProbeOutcome> {
  const nodeModulesDir    = path.join(projectDir, 'node_modules');
  const entryFile          = resolvePackageEntryFile(nodeModulesDir, pkgName);

  if (!entryFile) {
    return {
      name: pkgName,
      resolvable: false,
      error: 'could not resolve an entry point (missing/unreadable package.json, or no matching export)',
      observedCapabilities: [],
      violations: [],
    };
  }

  const result = await executeUnderWarden(entryFile, {
    lockfile,
    enforce,
    profile: 'default' as import('../runtime/moduleLoaderHook').Profile,
    timeoutMs,
    json: false,
    onViolationAction: 'log',
    stack: false,
    label: `Probing ${pkgName}`,
    quiet: true,
  });

  const observedCapabilities = [...new Set(result.violations.map(v => v.cap))].sort() as Capability[];
  return { name: pkgName, resolvable: true, observedCapabilities, violations: result.violations };
}

/** Merge a probe outcome into the lockfile: records observedCapabilities, and forces
 *  pending-review when a capability was observed that the static scan never declared. */
export function applyProbeOutcome(lockfile: LockfileData, key: string, outcome: ProbeOutcome): boolean {
  const entry = lockfile.packages[key];
  if (!entry || !outcome.resolvable) return false;

  entry.observedCapabilities = outcome.observedCapabilities;
  const staticCaps           = new Set(entry.capabilities);
  const undeclared           = outcome.observedCapabilities.filter(c => !staticCaps.has(c));

  if (undeclared.length > 0) {
    const note    = `warden probe observed capability(ies) the static scan missed: ${undeclared.join(', ')} — re-review required.`;
    entry.note    = entry.note ? `${entry.note} ${note}` : note;
    if (entry.status === 'approved') entry.status = 'pending-review';
    return true;
  }
  return false;
}
