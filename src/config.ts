import * as fs from 'node:fs';
import * as path from 'node:path';

export const CONFIG_NAME = '.wardenrc.json';

export interface WardenConfig {
  /** Default profile for `warden run`. */
  profile?: 'strict' | 'default' | 'lenient';
  /** Package names (or name@version keys) excluded from `warden verify` violations. */
  ignore?: string[];
  /** Auto-approve all new packages after `warden install` / `warden update`. */
  autoApprove?: boolean;
  /** Extra registry URL prefixes trusted by `warden integrity`, in addition to the
   *  npm and yarn public registries (e.g. a private registry like Verdaccio or Artifactory). */
  registries?: string[];
  /** Package names never flagged as a typosquat, regardless of edit distance. */
  typosquatAllowlist?: string[];
  /** Maximum edit distance considered a typosquat match (default 1). Raising this
   *  trades precision for recall — expect more false positives. */
  typosquatMaxDistance?: number;
  /** Scopes (e.g. "@acme") expected to resolve from a private registry, not the public
   *  npm registry. Used by `warden integrity` to flag scope confusion. */
  privateScopes?: string[];
  /** Default settings for `warden ci`, overridable by its own CLI flags. */
  ci?: {
    /** Which checks make `warden ci` fail: any of 'new-capability', 'lifecycle-script',
     *  'typosquat', 'unanalyzable', 'native'. Equivalent to repeating `--fail-on`. */
    failOn?: string[];
    /** A git ref (tag/commit) whose committed `warden.lock.json` is compared against
     *  the current one to find drift. Equivalent to `--baseline`. */
    baseline?: string;
  };
  /** Default life-cycle script policy for `warden install`, overridable by `--lifecycle`.
   *  Unset means `warden install` behaves exactly as before this feature existed —
   *  scripts run normally, no interception at all. */
  lifecyclePolicy?: 'observe' | 'sandbox' | 'block';
}

export function readConfig(projectDir: string): WardenConfig {
  const configPath = path.join(projectDir, CONFIG_NAME);
  if (!fs.existsSync(configPath)) return {};
  try {
    return JSON.parse(fs.readFileSync(configPath, 'utf8')) as WardenConfig;
  } catch {
    return {};
  }
}

export function isIgnored(pkgKey: string, ignoreList: string[]): boolean {
  if (ignoreList.length === 0) return false;
  const nameEnd = pkgKey.lastIndexOf('@');
  if (nameEnd === -1) return ignoreList.includes(pkgKey);
  const name = pkgKey.slice(0, nameEnd);
  return ignoreList.includes(name) || ignoreList.includes(pkgKey);
}
