import * as path from 'node:path';
import * as fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import chalk from 'chalk';
import { analyzeLifecycleScriptRisk } from '../analyzer/scriptRisk';
import type { Capability } from '../analyzer/capabilityMap';
import { LockfileData } from '../policy/lockfile';
import { executeUnderWarden } from './execContext';

export const LIFECYCLE_SCRIPT_NAMES = ['preinstall', 'install', 'postinstall'];

// Matches a life-cycle script that is a direct `node <file>` invocation (optionally
// with node flags), e.g. "node install.js" or "node --no-warnings ./scripts/setup.cjs".
// Anything else (shell pipelines, node-gyp, prebuilt binary installers, npm-run-all, ...)
// runs outside Node's module system, so Warden's require/import hooks cannot see it.
export const NODE_FILE_SCRIPT_RE = /^\s*node\s+(?:--[\w-]+(?:=\S+)?\s+)*(["']?)([^\s"']+\.(?:c?js|mjs))\1(?:\s|$)/;

export type LifecycleMode = 'observe' | 'sandbox' | 'block';
export const LIFECYCLE_MODES: LifecycleMode[] = ['observe', 'sandbox', 'block'];

export interface LifecycleScriptOutcome {
  /** Whether Warden itself actually ran the command through its hooks. */
  ran: boolean;
  /** Whether the command was a direct `node <file>.js` invocation Warden can observe/enforce. */
  sandboxable: boolean;
  /** True if enforcement (sandbox mode) stopped it partway through on a violation. */
  blocked: boolean;
  /** Capability names actually triggered, when `ran` is true. */
  violations: string[];
  /** Static risk-pattern labels matched in the raw command text (always computed). */
  riskPatterns: string[];
  /** True when Warden refused to auto-run this and a human decision is needed. */
  requiresDecision: boolean;
  entryNotFound?: boolean;
}

/**
 * Run (or deliberately refuse to run) one life-cycle script command under a given
 * policy mode. Shared by `warden install --lifecycle` and `warden inspect-script
 * --lifecycle` — same mechanism, same honesty guarantee: never claim to have
 * observed or sandboxed a command this can't actually control.
 */
export async function runLifecycleScript(
  command: string,
  pkgDir: string,
  mode: LifecycleMode,
  lifecycleApproved: boolean,
  lockfile: LockfileData,
  timeoutMs: number,
  label: string,
): Promise<LifecycleScriptOutcome> {
  const riskPatterns    = analyzeLifecycleScriptRisk(command);
  const match            = NODE_FILE_SCRIPT_RE.exec(command);

  if (!match) {
    // Not sandboxable at all — never auto-run under sandbox/block (there is nothing
    // Warden can restrict about it). Under observe, this is exactly what the package
    // manager would have done anyway; Warden has no hook into it either way.
    return { ran: mode === 'observe', sandboxable: false, blocked: false, violations: [], riskPatterns, requiresDecision: mode !== 'observe' };
  }

  if (mode === 'block' && !lifecycleApproved) {
    return { ran: false, sandboxable: true, blocked: false, violations: [], riskPatterns, requiresDecision: true };
  }

  const entryFile = path.resolve(pkgDir, match[2]);
  if (!fs.existsSync(entryFile)) {
    return { ran: false, sandboxable: true, blocked: false, violations: [], riskPatterns, requiresDecision: true, entryNotFound: true };
  }

  const enforce    = mode === 'sandbox' || (mode === 'block' && lifecycleApproved);
  const result       = await executeUnderWarden(entryFile, {
    lockfile,
    enforce,
    profile: 'default' as import('../runtime/moduleLoaderHook').Profile,
    timeoutMs,
    json: false,
    onViolationAction: 'log',
    stack: false,
    label,
  });

  const violations = [...new Set(result.violations.map(v => v.cap))];
  return { ran: true, sandboxable: true, blocked: enforce && result.exitCode !== 0, violations, riskPatterns, requiresDecision: false };
}

/**
 * Ask a human what to do about a life-cycle script Warden refused to auto-run
 * (not sandboxable, or `block` mode without prior approval). Defaults to the
 * safe choice (skip) in a non-interactive session rather than guessing.
 */
export async function promptLifecycleDecision(
  pkgKey: string,
  scriptName: string,
  command: string,
  outcome: LifecycleScriptOutcome,
): Promise<'allow-once' | 'allow-always' | 'skip'> {
  console.log('');
  console.log(chalk.bold.underline(`Life-cycle decision needed: ${pkgKey} — ${scriptName}`));
  console.log(chalk.dim(`  Command: ${command}`));

  if (outcome.entryNotFound) {
    console.log(chalk.yellow('  Resolved entry file not found.'));
  } else if (!outcome.sandboxable) {
    console.log(chalk.yellow('  Not a direct `node <file>.js` invocation — Warden cannot sandbox or observe this command at all.'));
  } else {
    console.log(chalk.yellow('  Sandboxable, but this package has no prior approval under `block` mode.'));
  }

  if (outcome.riskPatterns.length > 0) {
    console.log(chalk.red.bold('  Risk patterns found in this command:'));
    for (const risk of outcome.riskPatterns) console.log(`    ${chalk.red('-')} ${risk}`);
  } else {
    console.log(chalk.dim('  No known risk patterns matched — this is not a guarantee the command is safe.'));
  }

  if (!outcome.sandboxable) {
    console.log(chalk.red.bold('  Choosing allow-once/allow-always here runs it completely unprotected — Warden has no way to restrict it.'));
  }

  if (!process.stdin.isTTY) {
    console.log(chalk.dim('  Non-interactive session — defaulting to skip. Re-run interactively, or `warden approve` the package first, to decide.'));
    return 'skip';
  }

  const readline    = await import('node:readline');
  const rl           = readline.createInterface({ input: process.stdin, output: process.stdout });
  const answer        = await new Promise<string>(resolve => rl.question(
    chalk.bold('  [allow-once] run it this one time / [allow-always] approve permanently / [skip] do not run: '),
    a => resolve(a.trim().toLowerCase()),
  ));
  rl.close();

  if (answer === 'allow-once' || answer === 'o') return 'allow-once';
  if (answer === 'allow-always' || answer === 'a') return 'allow-always';
  return 'skip';
}

/** Run every declared life-cycle script in the lockfile under the chosen policy,
 *  mutating each entry's `lifecyclePolicy`/`lifecycleApproved`/`lifecycleViolations`
 *  in place. Used by `warden install --lifecycle` after the package manager installs
 *  with scripts suppressed (`--ignore-scripts`), so nothing has run automatically yet. */
export async function runLifecycleScriptsForProject(
  nodeModulesDir: string,
  lockfile: LockfileData,
  mode: LifecycleMode,
  timeoutMs: number,
): Promise<void> {
  const entries = Object.entries(lockfile.packages).filter(([, p]) => (p.lifecycleScripts?.length ?? 0) > 0);
  if (entries.length === 0) return;

  console.log(chalk.bold(`\nWarden install — running ${entries.length} package(s)' life-cycle scripts under --lifecycle ${mode}...`));

  for (const [key, entry] of entries) {
    const name     = key.slice(0, key.lastIndexOf('@'));
    const pkgDir    = name.startsWith('@') ? path.join(nodeModulesDir, ...name.split('/')) : path.join(nodeModulesDir, name);

    let pkgJson: { scripts?: Record<string, string> };
    try {
      pkgJson = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'));
    } catch {
      continue;
    }
    const scripts = pkgJson.scripts ?? {};

    entry.lifecyclePolicy    = mode;
    const allViolations       = new Set<string>(entry.lifecycleViolations ?? []);

    for (const scriptName of entry.lifecycleScripts ?? []) {
      const command = scripts[scriptName];
      if (!command) continue;

      let outcome = await runLifecycleScript(
        command, pkgDir, mode, entry.lifecycleApproved ?? false, lockfile, timeoutMs,
        `Life-cycle (${mode}): ${key} ${scriptName}`,
      );

      if (outcome.requiresDecision) {
        const decision = await promptLifecycleDecision(key, scriptName, command, outcome);

        if (decision === 'skip') {
          console.log(chalk.yellow(`  Skipped ${key} — ${scriptName} (no decision to run it).`));
          continue;
        }

        if (decision === 'allow-always') entry.lifecycleApproved = true;

        if (outcome.sandboxable && !outcome.entryNotFound) {
          // Re-run now that it's approved — still enforced, since we CAN protect this one.
          outcome = await runLifecycleScript(
            command, pkgDir, 'sandbox', true, lockfile, timeoutMs,
            `Life-cycle (${mode}): ${key} ${scriptName}`,
          );
        } else if (!outcome.entryNotFound) {
          console.log(chalk.dim(`  Running un-sandboxable command directly, with no protection: ${command}`));
          spawnSync(command, { cwd: pkgDir, stdio: 'inherit', shell: true, timeout: timeoutMs || undefined });
        }
      }

      for (const v of outcome.violations) allViolations.add(v);
    }

    if (allViolations.size > 0) {
      entry.lifecycleViolations    = [...allViolations] as Capability[];
      const note                    = `Life-cycle script triggered capability(ies) under --lifecycle ${mode}: ${[...allViolations].join(', ')} — re-review required.`;
      entry.note                    = entry.note ? `${entry.note} ${note}` : note;
      if (entry.status === 'approved') entry.status = 'pending-review';
    }
  }
}
