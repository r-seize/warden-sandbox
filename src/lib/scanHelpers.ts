import * as path from 'node:path';
import * as fs from 'node:fs';
import { ScanCacheEntry, loadGlobalCache } from '../analyzer/packageScanner';
import { LockfileData } from '../policy/lockfile';
import { WardenConfig } from '../config';
import { TyposquatOptions } from '../analyzer/typosquat';

export function buildCacheFromLockfile(lock: LockfileData | null): Map<string, ScanCacheEntry> {
  const globalCache    = loadGlobalCache();
  const cache          = new Map<string, ScanCacheEntry>(globalCache);
  if (!lock) return cache;
  for (const [key, policy] of Object.entries(lock.packages)) {
    cache.set(key, {
      contentHash: policy.contentHash,
      result: {
        name: key.slice(0, key.lastIndexOf('@')),
        version: key.slice(key.lastIndexOf('@') + 1),
        contentHash: policy.contentHash,
        capabilities: policy.capabilities,
        status: policy.status === 'unsandboxed' ? 'unsandboxed' : 'scanned',
        hasNativeBindings: policy.status === 'unsandboxed',
        unanalyzableFiles: [],
        fileCount: 0,
        lifecycleScripts: policy.lifecycleScripts ?? [],
        lifecycleScriptRisks: policy.lifecycleScriptRisks ?? [],
        typosquatOf: policy.typosquatOf ?? null,
        evasionPatterns: policy.evasionPatterns ?? [],
      },
    });
  }
  return cache;
}

export function buildTyposquatOptions(config: WardenConfig): TyposquatOptions {
  return {
    allowlist: config.typosquatAllowlist ? new Set(config.typosquatAllowlist) : undefined,
    maxDistance: config.typosquatMaxDistance,
  };
}

export function detectPackageManager(projectDir: string): 'npm' | 'pnpm' | 'yarn' {
  if (fs.existsSync(path.join(projectDir, 'pnpm-lock.yaml'))) return 'pnpm';
  if (fs.existsSync(path.join(projectDir, 'yarn.lock'))) return 'yarn';
  return 'npm';
}
