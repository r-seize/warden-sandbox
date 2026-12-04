#!/usr/bin/env node
import * as path from 'node:path';
import * as fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { Command } from 'commander';
import {
  scanProject,
  discoverScanTargets,
  ScanCacheEntry,
  loadGlobalCache,
} from './analyzer/packageScanner';
import { VERSION } from './version';
import { buildPolicyMap } from './policy/policyGenerator';
import {
  readLockfile,
  writeLockfile,
  mergeLockfile,
  LockfileData,
  LOCKFILE_NAME,
} from './policy/lockfile';
import { diffLockfiles, DiffSummary } from './policy/policyDiff';
import {
  printScanSummary,
  printDiffSummary,
  printLockfileOverview,
  printVerifyResult,
  printProgress,
  printStatus,
  printAudit,
  printExplain,
  printDepGraph,
  generateMarkdownReport,
  generateJUnitReport,
  generateSarifReport,
  createProgressPrinter,
  formatCapability,
} from './report/cliReport';
import chalk from 'chalk';
import { readConfig, isIgnored, WardenConfig } from './config';
import { TyposquatOptions } from './analyzer/typosquat';
import { parseYarnLockfile, parsePnpmLockfile, LockfileIntegrityEntry, LockfileKind } from './analyzer/lockfileParsers';
import { analyzeLifecycleScriptRisk } from './analyzer/scriptRisk';
import { parseApproveChoice, applyApproveChoice } from './policy/approveChoice';
import type { Capability } from './analyzer/capabilityMap';
import { explainPackage } from './analyzer/explainer';
import { buildDepGraph } from './analyzer/depGraph';
import { recommendConfig } from './policy/policyGenerator';

const program = new Command();

program
  .name('warden')
  .description('Runtime capability sandboxing for Node.js dependencies')
  .version(VERSION);

// ─── scan ────────────────────────────────────────────────────────────────────

program
  .command('scan')
  .description('Scan node_modules and generate/update warden.lock.json')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--no-progress', 'Disable progress output')
  .option('--json', 'Output raw JSON instead of human-readable report')
  .option('-v, --verbose', 'Show per-package scan timing, file counts, and cache hits')
  .action(async (opts: { dir: string; progress: boolean; json: boolean; verbose: boolean }) => {
    const projectDir        = path.resolve(opts.dir);
    const nodeModulesDir    = path.join(projectDir, 'node_modules');

    if (!fs.existsSync(nodeModulesDir)) {
      console.error(chalk.red(`Error: No node_modules found at ${nodeModulesDir}`));
      console.error(chalk.dim('  Run `npm install` (or `pnpm install` / `yarn`) first.'));
      process.exit(2);
    }

    // Load existing lockfile to use as scan cache
    const existing            = readLockfile(projectDir);
    const cache               = buildCacheFromLockfile(existing);
    const typosquatOptions    = buildTyposquatOptions(readConfig(projectDir));

    if (!opts.json) {
      console.log(chalk.bold(`\nWarden scan — ${projectDir}`));
    }

    const startTime          = Date.now();
    const progressPrinter    = opts.progress ? createProgressPrinter() : undefined;

    const verboseLines: string[]    = [];
    const onVerbose                 = opts.verbose
      ? (info: { pkg: string; cached: boolean; timeMs: number; fileCount: number }) => {
          const hit = info.cached ? chalk.green('[cache]') : chalk.dim('[scan] ');
          verboseLines.push(`  ${hit} ${chalk.dim(info.pkg.padEnd(40))} ${info.fileCount} files  ${info.timeMs}ms`);
        }
      : undefined;

    const results = await scanProject(
      projectDir,
      cache,
      progressPrinter,
      true,
      onVerbose,
      typosquatOptions,
    );

    const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);

    if (opts.json) {
      const newPolicies    = buildPolicyMap(results);
      const merged         = mergeLockfile(existing, newPolicies);
      console.log(JSON.stringify(merged, null, 2));
      return;
    }

    printScanSummary(results);
    console.log(chalk.dim(`  Scanned ${results.length} packages in ${elapsed}s`));

    if (opts.verbose && verboseLines.length > 0) {
      console.log('');
      console.log(chalk.bold('  Verbose scan details:'));
      for (const line of verboseLines) console.log(line);
    }

    // Write/update lockfile
    const newPolicies    = buildPolicyMap(results);
    const merged         = mergeLockfile(existing, newPolicies);
    writeLockfile(projectDir, merged);

    const lockPath = path.join(projectDir, LOCKFILE_NAME);
    console.log(chalk.green(`\n  Lockfile written to ${lockPath}`));

    // Show overview of pending-review packages
    const pending = Object.values(merged.packages).filter(p => p.status === 'pending-review');
    if (pending.length > 0) {
      console.log(chalk.yellow(`\n  ${pending.length} package(s) require review before enforcement can be enabled.`));
      console.log(chalk.dim('  Run `warden diff` to see what changed, then edit warden.lock.json to approve packages.'));
    }

    printLockfileOverview(merged);
  });

// ─── diff ────────────────────────────────────────────────────────────────────

program
  .command('diff')
  .description('Show capability changes between the current node_modules and the committed lockfile')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--from <lockfile>', 'Path to the baseline lockfile (default: warden.lock.json in --dir)')
  .option('--to <lockfile>', 'Path to the new lockfile (default: scan node_modules now)')
  .option('--since <date>', 'Compare against the lockfile from git history at the given date (e.g. "2026-08-01")')
  .option('-v, --verbose', 'Show content-only changes too')
  .action(async (opts: { dir: string; from?: string; to?: string; since?: string; verbose: boolean }) => {
    const projectDir = path.resolve(opts.dir);

    let oldLock: LockfileData | null;
    let newLock: LockfileData;

    if (opts.since) {
      const result = spawnSync('git', ['show', `HEAD@{${opts.since}}:warden.lock.json`], {
        cwd: projectDir,
        encoding: 'utf8',
      });
      if (result.status !== 0 || !result.stdout) {
        console.error(chalk.red(`Error: Could not retrieve warden.lock.json at date "${opts.since}" from git history.`));
        console.error(chalk.dim('  Make sure warden.lock.json is committed and the date is valid (e.g. "2026-08-01").'));
        process.exit(2);
      }
      oldLock = JSON.parse(result.stdout) as LockfileData;
    } else if (opts.from) {
      const raw    = fs.readFileSync(path.resolve(opts.from), 'utf8');
      oldLock      = JSON.parse(raw) as LockfileData;
    } else {
      oldLock = readLockfile(projectDir);
    }

    if (opts.to) {
      const raw    = fs.readFileSync(path.resolve(opts.to), 'utf8');
      newLock      = JSON.parse(raw) as LockfileData;
    } else {
      // Scan current node_modules
      const nodeModulesDir = path.join(projectDir, 'node_modules');
      if (!fs.existsSync(nodeModulesDir)) {
        console.error(chalk.red(`Error: No node_modules at ${nodeModulesDir}`));
        console.error(chalk.dim('  Run `warden scan` first, or pass --to <lockfile> to diff against a file.'));
        process.exit(2);
      }
      const cache = buildCacheFromLockfile(oldLock);
      console.log(chalk.bold('\nWarden — scanning node_modules for diff...'));
      const results        = await scanProject(projectDir, cache, (d, t, p) => printProgress(d, t, p), true, undefined, buildTyposquatOptions(readConfig(projectDir)));
      const newPolicies    = buildPolicyMap(results);
      newLock              = mergeLockfile(null, newPolicies);
    }

    const summary = diffLockfiles(oldLock, newLock);
    printDiffSummary(summary, opts.verbose);
  });

// ─── verify ──────────────────────────────────────────────────────────────────

program
  .command('verify')
  .description('Verify node_modules matches committed lockfile (exits non-zero if diverged)')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--json', 'Output machine-readable JSON (for CI pipelines)')
  .option('--sarif', 'Output SARIF 2.1.0 JSON (for GitHub Advanced Security / code scanning)')
  .option('--junit', 'Output JUnit XML (for Jenkins / GitLab CI test reporters)')
  .action(async (opts: { dir: string; json: boolean; sarif: boolean; junit: boolean }) => {
    const projectDir    = path.resolve(opts.dir);
    const existing      = readLockfile(projectDir);

    if (!existing) {
      console.error(chalk.red('Error: No warden.lock.json found.'));
      console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
      process.exit(2);
    }

    const nodeModulesDir = path.join(projectDir, 'node_modules');
    if (!fs.existsSync(nodeModulesDir)) {
      console.error(chalk.red(`Error: No node_modules at ${nodeModulesDir}`));
      console.error(chalk.dim('  Run `npm install` (or `pnpm install` / `yarn`) first.'));
      process.exit(2);
    }

    const config         = readConfig(projectDir);
    const cache          = buildCacheFromLockfile(existing);
    const machineOutput  = opts.json || opts.sarif || opts.junit;
    if (!machineOutput) console.log(chalk.bold('\nWarden verify — scanning node_modules...'));
    const results        = await scanProject(projectDir, cache, machineOutput ? undefined : (d, t, p) => printProgress(d, t, p), true, undefined, buildTyposquatOptions(config));
    const newPolicies    = buildPolicyMap(results);

    const ignoreList              = config.ignore ?? [];
    const violations: string[]    = [];

    for (const [key, newPolicy] of Object.entries(newPolicies)) {
      if (isIgnored(key, ignoreList)) continue;

      const lockedPolicy = existing.packages[key];

      if (!lockedPolicy) {
        violations.push(`${key}: not in lockfile (run 'warden scan' to register)`);
        continue;
      }

      // Checked independently of the content-hash branch below: a typosquat match is a
      // property of the package NAME, so it can newly apply to an already-approved,
      // content-unchanged entry (e.g. after upgrading warden to a version with a larger
      // typosquat list, or one that didn't have this detection at all).
      if (newPolicy.typosquatOf && newPolicy.typosquatOf !== lockedPolicy.typosquatOf) {
        violations.push(`${key}: package name is a likely typosquat of "${newPolicy.typosquatOf}" — re-review required`);
      }

      const newRiskyScripts = (newPolicy.lifecycleScriptRisks ?? []).filter(
        r => !(lockedPolicy.lifecycleScriptRisks ?? []).includes(r),
      );
      if (newRiskyScripts.length > 0) {
        violations.push(`${key}: life-cycle script matches risk pattern(s): ${newRiskyScripts.join('; ')} — re-review required`);
      }

      const newEvasionPatterns = (newPolicy.evasionPatterns ?? []).filter(
        p => !(lockedPolicy.evasionPatterns ?? []).includes(p),
      );
      if (newEvasionPatterns.length > 0) {
        violations.push(`${key}: code matches evasion pattern(s): ${newEvasionPatterns.join('; ')} — re-review required`);
      }

      if (lockedPolicy.contentHash !== newPolicy.contentHash) {
        violations.push(`${key}: content hash changed (package modified since last scan)`);
        continue;
      }

      const lockedCaps    = new Set(lockedPolicy.capabilities);
      const newCaps       = newPolicy.capabilities.filter(c => !lockedCaps.has(c));
      if (newCaps.length > 0) {
        violations.push(`${key}: new capabilities detected: ${newCaps.join(', ')}`);
      }

      if (lockedPolicy.status === 'pending-review') {
        violations.push(`${key}: status is 'pending-review' — explicit approval required`);
      }
    }

    // Packages removed from node_modules are not a violation — nothing to check for them.

    const ok = violations.length === 0;

    if (opts.sarif) {
      console.log(JSON.stringify(generateSarifReport(violations), null, 2));
      process.exit(ok ? 0 : 1);
    }

    if (opts.junit) {
      process.stdout.write(generateJUnitReport(violations));
      process.exit(ok ? 0 : 1);
    }

    if (opts.json) {
      console.log(JSON.stringify({ ok, violations }, null, 2));
    } else {
      console.log('');
      printVerifyResult(violations, ok);
    }
    process.exit(ok ? 0 : 1);
  });

// ─── approve ─────────────────────────────────────────────────────────────────

program
  .command('approve [packages...]')
  .description('Approve packages in warden.lock.json (marks them as reviewed)')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--all', 'Approve all pending-review packages')
  .option('--rescan', 'Re-scan packages before approving (ensures capabilities are up-to-date)')
  .option(
    '--capability <cap>',
    'Approve only a specific capability (e.g. network). The package will be blocked from using any other capability.',
  )
  .option('--note <text>', 'Add a human-readable note to the approval (stored in warden.lock.json)')
  .option('--deny <cap>', 'Explicitly deny a specific capability (complement of --capability): package will be blocked from this capability even if it declared it')
  .option('-i, --interactive', 'Walk through each package one at a time, showing the evidence behind its capabilities before deciding')
  .action(async (pkgArgs: string[], opts: { dir: string; all: boolean; rescan: boolean; capability?: string; note?: string; deny?: string; interactive: boolean }) => {
    const projectDir = path.resolve(opts.dir);

    const VALID_CAPS = new Set(['network', 'process-spawn', 'dynamic-code', 'native-binding', 'filesystem-write', 'env-access', 'filesystem-read']);
    if (opts.capability && !VALID_CAPS.has(opts.capability)) {
      console.error(chalk.red(`Error: Unknown capability "${opts.capability}". Valid values: ${[...VALID_CAPS].join(', ')}`));
      process.exit(2);
    }
    if (opts.deny && !VALID_CAPS.has(opts.deny)) {
      console.error(chalk.red(`Error: Unknown capability "${opts.deny}". Valid values: ${[...VALID_CAPS].join(', ')}`));
      process.exit(2);
    }

    const lockfile = readLockfile(projectDir);

    if (!lockfile) {
      console.error(chalk.red('Error: No warden.lock.json found.'));
      console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
      process.exit(2);
    }

    if (!opts.all && !opts.interactive && pkgArgs.length === 0) {
      console.error(chalk.red('Error: Specify package name(s) or use --all.'));
      console.error(chalk.dim('  Examples:'));
      console.error(chalk.dim('    warden approve axios'));
      console.error(chalk.dim('    warden approve axios lodash debug'));
      console.error(chalk.dim('    warden approve --all'));
      console.error(chalk.dim('    warden approve --interactive'));
      process.exit(2);
    }

    // Determine which lockfile keys to approve
    let keysToApprove: string[];

    if (opts.all || (opts.interactive && pkgArgs.length === 0)) {
      keysToApprove = Object.entries(lockfile.packages)
        .filter(([, p]) => p.status === 'pending-review')
        .map(([k]) => k);

      if (keysToApprove.length === 0) {
        console.log(chalk.green('\n  Nothing to approve — no packages are pending review.'));
        return;
      }
    } else {
      keysToApprove = pkgArgs.flatMap(arg => {
        // Match by exact key ("axios@1.6.0") or by name only ("axios")
        const exact = lockfile.packages[arg] ? [arg] : [];
        if (exact.length > 0) return exact;

        const byName = Object.keys(lockfile.packages).filter(k => {
          const nameEnd = k.lastIndexOf('@');
          return k.slice(0, nameEnd) === arg;
        });

        if (byName.length === 0) {
          console.error(chalk.red(`  Error: "${arg}" not found in lockfile.`));
        }
        return byName;
      });
    }

    if (keysToApprove.length === 0) {
      process.exit(1);
    }

    // Optional re-scan before approving
    if (opts.rescan) {
      const nodeModulesDir = path.join(projectDir, 'node_modules');
      if (fs.existsSync(nodeModulesDir)) {
        console.log(chalk.dim('\n  Re-scanning packages before approving...'));
        const { scanProject: rescanProject }    = await import('./analyzer/packageScanner') as typeof import('./analyzer/packageScanner');
        const { buildPolicyMap }                = await import('./policy/policyGenerator') as typeof import('./policy/policyGenerator');
        const cache                              = buildCacheFromLockfile(lockfile);
        const results                            = await rescanProject(projectDir, cache, undefined, true, undefined, buildTyposquatOptions(readConfig(projectDir)));
        const fresh                  = buildPolicyMap(results);
        // Update capabilities from fresh scan (but don't overwrite status yet)
        for (const [key, newPol] of Object.entries(fresh)) {
          if (lockfile.packages[key]) {
            lockfile.packages[key].capabilities    = newPol.capabilities;
            lockfile.packages[key].contentHash     = newPol.contentHash;
          }
        }
      }
    }

    if (opts.interactive) {
      const nodeModulesDir    = path.join(projectDir, 'node_modules');
      const readline           = await import('node:readline');
      const rl                 = readline.createInterface({ input: process.stdin, output: process.stdout });
      const ask = (q: string): Promise<string> =>
        new Promise(resolve => rl.question(q, answer => resolve(answer.trim())));

      let changed    = 0;
      let quit        = false;

      for (const key of keysToApprove) {
        if (quit) break;
        const entry = lockfile.packages[key];
        if (!entry) continue;

        if (entry.status === 'unsandboxed') {
          console.log(chalk.yellow(`\n  !  Skipping ${chalk.bold(key)} `) + chalk.dim('(native .node addon — cannot be sandboxed)'));
          continue;
        }

        const pkgName = key.slice(0, key.lastIndexOf('@'));

        console.log('');
        console.log(chalk.bold.underline(key));
        console.log(`  Status: ${entry.status}   Capabilities: ${entry.capabilities.join(', ') || 'none'}`);
        if (entry.note) console.log(chalk.dim(`  Note: ${entry.note}`));

        if (entry.capabilities.length > 0) {
          const explanation = explainPackage(nodeModulesDir, pkgName);
          if (explanation.evidence.length > 0) {
            console.log(chalk.dim('  Evidence:'));
            for (const ev of explanation.evidence.slice(0, 8)) {
              console.log(`    ${chalk.dim(`[${ev.capability}]`)} ${ev.file}:${ev.line}  ${chalk.dim(ev.snippet)}`);
            }
            if (explanation.evidence.length > 8) {
              console.log(chalk.dim(`    ... and ${explanation.evidence.length - 8} more (run \`warden explain ${pkgName}\` for all)`));
            }
          }
        }

        const rawChoice    = await ask(chalk.bold(
          '  [a]llow all / [d]eny a capability / [r]estrict to a capability / [s]kip / [q]uit: ',
        ));
        const choice       = parseApproveChoice(rawChoice);

        if (choice === 'quit') { quit = true; break; }

        let capAnswer: string | undefined;
        if (choice === 'deny' || choice === 'restrict') {
          capAnswer = await ask(`  Capability to ${choice === 'deny' ? 'deny' : 'restrict to'} (${entry.capabilities.join(', ') || 'none'}): `);
        }

        const noteAnswer = choice === 'allow' || choice === 'deny' || choice === 'restrict'
          ? await ask('  Note (optional, press enter to skip): ')
          : undefined;

        const result = applyApproveChoice(entry, choice, capAnswer, noteAnswer, VALID_CAPS);

        if (result.changed) {
          changed++;
          console.log(chalk.green(`  + ${key} ${result.message}`));
        } else {
          console.log(chalk.dim(`  ${result.message}`));
        }
      }

      rl.close();

      if (changed > 0) {
        lockfile.generatedAt = new Date().toISOString();
        writeLockfile(projectDir, lockfile);
        console.log(chalk.green(`\n  ${changed} package(s) approved — ${LOCKFILE_NAME} updated.`));
      } else {
        console.log(chalk.dim('\n  No changes made.'));
      }
      return;
    }

    console.log('');
    let approved = 0;

    for (const key of keysToApprove) {
      const entry = lockfile.packages[key];
      if (!entry) continue;

      if (entry.status === 'unsandboxed') {
        console.log(
          chalk.yellow(`  !  Skipping ${chalk.bold(key)} `) +
          chalk.dim('(native .node addon — cannot be sandboxed, approval not meaningful)'),
        );
        continue;
      }

      const prevStatus    = entry.status;
      entry.status        = 'approved';
      delete entry.note;

      if (opts.note) { entry.note = opts.note; }

      if (opts.capability) {
        // Per-capability approval: record only the approved capability as allowed.
        // The hook uses allowedCapabilities (when present) in enforce mode.
        const existing = new Set(entry.allowedCapabilities ?? []);
        existing.add(opts.capability as import('./analyzer/capabilityMap').Capability);
        entry.allowedCapabilities = [...existing];
      } else {
        // Full approval: clear any previous per-capability restriction.
        delete entry.allowedCapabilities;
      }

      if (opts.deny) {
        const existingDenied = new Set(entry.deniedCapabilities ?? []);
        existingDenied.add(opts.deny as import('./analyzer/capabilityMap').Capability);
        entry.deniedCapabilities = [...existingDenied];
      }
      // Intentionally don't clear deniedCapabilities when --deny is absent:
      // re-approving preserves existing explicit denials. Use `warden unapprove` to reset.

      const capStr = opts.capability
        ? chalk.dim(`[allowed: ${opts.capability}]`)
        : entry.capabilities.length > 0
        ? chalk.dim(`[${entry.capabilities.join(', ')}]`)
        : chalk.dim('[no capabilities]');

      const statusChange = prevStatus !== 'approved'
        ? chalk.dim(` ${prevStatus} →`) + chalk.green(' approved')
        : chalk.green(' already approved');

      console.log(`  ${chalk.green('+')} ${chalk.bold(key)}  ${capStr}${statusChange}`);
      approved++;
    }

    if (approved > 0) {
      lockfile.generatedAt = new Date().toISOString();
      writeLockfile(projectDir, lockfile);
      console.log(chalk.green(`\n  ${approved} package(s) approved — ${LOCKFILE_NAME} updated.`));
    } else {
      console.log(chalk.dim('\n  No changes made.'));
    }
  });

// ─── run ─────────────────────────────────────────────────────────────────────

program
  .command('run <script>')
  .description('Execute a script with Warden observation (or enforcement with --enforce)')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--enforce', 'Block capability violations instead of just logging them')
  .option('--watch', 'Re-run the script whenever it changes (spawns a fresh child process each time)')
  .option(
    '--profile <profile>',
    'Policy profile: strict (additionally blocks env-access), lenient (allows filesystem-read + env-access without approval)',
  )
  .option('--timeout <ms>', 'Kill the script if it runs longer than this many milliseconds')
  .option('--json', 'Emit violations as ndjson to stderr instead of human-readable messages')
  .option(
    '--on-violation <action>',
    'What to do on a violation: log (default), block (exit 1), or prompt (interactive)',
    'log',
  )
  .option('--stack', 'Attach a full stack trace to every violation event')
  .action(async (scriptArg: string, opts: { dir: string; enforce: boolean; watch: boolean; profile?: string; timeout?: string; json: boolean; onViolation: string; stack: boolean }) => {
    const projectDir    = path.resolve(opts.dir);
    const config        = readConfig(projectDir);
    const profile       = (opts.profile ?? config.profile ?? 'default') as import('./runtime/moduleLoaderHook').Profile;
    const timeoutMs     = opts.timeout ? parseInt(opts.timeout, 10) : 0;
    const scriptPath    = path.resolve(scriptArg);

    if (!fs.existsSync(scriptPath)) {
      console.error(chalk.red(`Error: Script not found: ${scriptPath}`));
      console.error(chalk.dim(`  Checked: ${scriptPath}`));
      process.exit(2);
    }

    const validOnViolation = ['log', 'block', 'prompt'];
    if (!validOnViolation.includes(opts.onViolation)) {
      console.error(chalk.red(`Error: Invalid --on-violation value "${opts.onViolation}". Valid values: ${validOnViolation.join(', ')}`));
      process.exit(2);
    }

    const validProfiles = ['strict', 'default', 'lenient'];
    if (!validProfiles.includes(profile)) {
      console.error(chalk.red(`Error: Invalid profile "${profile}". Valid values: ${validProfiles.join(', ')}`));
      process.exit(2);
    }

    // --watch: delegate to child processes so hooks can be re-installed each run
    if (opts.watch) {
      const runArgs = [process.argv[1], 'run', scriptArg, '--dir', projectDir];
      if (opts.enforce) runArgs.push('--enforce');
      if (profile !== 'default') runArgs.push('--profile', profile);
      if (timeoutMs > 0) runArgs.push('--timeout', String(timeoutMs));

      const doRun = () => {
        process.stdout.write(chalk.dim(`\n[Warden] > Running ${scriptArg}\n`));
        spawnSync(process.execPath, runArgs, { stdio: 'inherit', timeout: timeoutMs || undefined });
      };

      doRun();
      process.stdout.write(chalk.dim(`\n[Warden] Watching ${scriptArg} for changes… (Ctrl+C to stop)\n`));

      let debounce: ReturnType<typeof setTimeout> | null = null;
      fs.watch(scriptPath, () => {
        if (debounce) clearTimeout(debounce);
        debounce = setTimeout(doRun, 150);
      });
      return; // keep process alive via fs.watch
    }

    const lockfile = readLockfile(projectDir);
    if (!lockfile) {
      console.error(chalk.red('Error: No warden.lock.json found.'));
      console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
      process.exit(2);
    }

    const result = await executeUnderWarden(scriptPath, {
      lockfile,
      enforce: opts.enforce,
      profile,
      timeoutMs,
      json: opts.json,
      onViolationAction: opts.onViolation as 'log' | 'block' | 'prompt',
      stack: opts.stack,
      label: `Running ${scriptArg}`,
    });
    process.exitCode = result.exitCode;
  });

// ─── Helpers ─────────────────────────────────────────────────────────────────

interface WardenExecOptions {
  lockfile: LockfileData;
  enforce: boolean;
  profile: import('./runtime/moduleLoaderHook').Profile;
  timeoutMs: number;
  json: boolean;
  onViolationAction: 'log' | 'block' | 'prompt';
  stack: boolean;
  /** Printed above the mode banner, e.g. "Running script.js". */
  label: string;
  /** Suppress the label/mode banner and the violation summary — for callers
   *  (like `warden probe --json`) that need clean stdout to print their own JSON. */
  quiet?: boolean;
}

/**
 * Install Warden's CJS/ESM module hooks, run `scriptPath` under them, print a
 * violation summary, and return an exit code. Shared by `warden run` and
 * `warden inspect-script` — both ultimately just need "execute this one
 * Node.js entry file under the lockfile's policy" with the same reporting.
 */
interface ExecuteUnderWardenResult {
  exitCode: number;
  violations: Array<{ pkg: string; cap: string; api: string; stack?: string }>;
}

async function executeUnderWarden(scriptPath: string, opts: WardenExecOptions): Promise<ExecuteUnderWardenResult> {
  // Capture native import() before SES's lockdown() can patch Function.
  // new Function prevents tsc (module: CommonJS) from rewriting import() → require().
  // Must be created before any require('./runtime/...') calls since loading
  // moduleLoaderHook triggers ses/lockdown when --enforce is active.
  const { pathToFileURL }    = require('node:url') as typeof import('node:url');
  const nativeImport         = new Function('url', 'return import(url)') as (url: string) => Promise<unknown>;

  // Lazy imports: avoid loading ses before this command is chosen
  // (lockdown() must only be called here, not at module-load time)
  const { installModuleLoaderHook }    = require('./runtime/moduleLoaderHook') as typeof import('./runtime/moduleLoaderHook');
  const { installEsmLoaderHook }       = require('./runtime/esmLoaderHook') as typeof import('./runtime/esmLoaderHook');
  const { createViolationHandler }     = require('./runtime/violationHandler') as typeof import('./runtime/violationHandler');

  const violationLog: Array<{ pkg: string; cap: string; api: string; stack?: string }> = [];

  // --on-violation block maps to 'exit' mode; 'log' and 'prompt' both log for now.
  // 'prompt' is interactive and only meaningful outside --enforce.
  const resolvedMode = opts.enforce
    ? 'throw'
    : opts.onViolationAction === 'block'
    ? 'exit'
    : 'log';

  const onViolation = createViolationHandler({
    mode: resolvedMode,
    jsonLogging: opts.json,
    captureStack: opts.stack,
    onViolation: (event) => {
      violationLog.push({ pkg: event.packageName, cap: event.capability, api: event.apiAccessed, stack: event.stack });
    },
  });

  // ESM violations arrive via MessagePort from the loader thread — calling them
  // from an event listener in enforce (throw) mode would produce an uncaught
  // event-loop exception (caught by SES before our try/catch).
  // ESM enforcement is handled by the loader thread returning stub modules;
  // we only need to log violations in the main thread.
  const esmOnViolation = createViolationHandler({
    mode: 'log',
    jsonLogging: opts.json,
    captureStack: opts.stack,
    onViolation: (event) => {
      violationLog.push({ pkg: event.packageName, cap: event.capability, api: event.apiAccessed, stack: event.stack });
    },
  });

  if (!opts.quiet) {
    console.log(chalk.dim(`\n[Warden] > ${opts.label}`));

    const profileLabel    = opts.profile !== 'default' ? chalk.dim(` [${opts.profile}]`) : '';
    const modeLabel        = opts.enforce
      ? chalk.yellow.bold('[Warden] enforce mode active — violations will throw') + profileLabel
      : chalk.cyan.bold('[Warden] observation mode — violations will be logged') + profileLabel;
    console.log('\n' + modeLabel + '\n');
  }

  // Install CJS hook (Module._load)
  const uninstallCjs = installModuleLoaderHook(opts.lockfile, opts.enforce, onViolation, opts.profile);

  // Install ESM hook (module.register) — works for import() and ESM scripts
  const uninstallEsm = installEsmLoaderHook(opts.lockfile, opts.enforce, esmOnViolation, opts.profile);

  // Detect whether the target script is ESM
  const isEsm = isEsmScript(scriptPath);

  let timeoutHandle: ReturnType<typeof setTimeout> | null = null;
  if (opts.timeoutMs > 0) {
    timeoutHandle = setTimeout(() => {
      console.error(chalk.red(`\n[Warden] Timeout: script exceeded ${opts.timeoutMs}ms`));
      process.exit(1);
    }, opts.timeoutMs);
    timeoutHandle.unref();
  }

  let exitCode = 0;
  try {
    if (isEsm) {
      await nativeImport(pathToFileURL(scriptPath).href);
    } else {
      require(scriptPath);
    }
  } catch (err) {
    console.error(chalk.red(`\n[Warden] Script exited with error: ${(err as Error).message}`));
    exitCode = 1;
  } finally {
    if (timeoutHandle) clearTimeout(timeoutHandle);
    uninstallCjs();
    // Drain pending ESM violation port messages before unregistering listeners.
    // Port messages from the loader thread are macrotasks — one setImmediate tick
    // lets the poll phase process them before we remove the listener.
    if (isEsm) {
      await new Promise<void>(resolve => setImmediate(resolve));
    }
    uninstallEsm();
    if (!opts.quiet) {
      if (violationLog.length > 0) {
        console.log(chalk.bold(`\n[Warden] ${violationLog.length} violation(s) recorded:`));
        for (const v of violationLog) {
          console.log(`  ${chalk.red('-')} ${v.pkg} → ${v.api} (${v.cap})`);
        }
      } else {
        console.log(chalk.green('\n[Warden] No capability violations detected.'));
      }
    }
  }

  return { exitCode, violations: violationLog };
}

function isEsmScript(scriptPath: string): boolean {
  if (scriptPath.endsWith('.mjs')) return true;
  if (scriptPath.endsWith('.cjs')) return false;
  // Check nearest package.json for "type": "module"
  let dir = path.dirname(scriptPath);
  for (let i = 0; i < 5; i++) {
    const pkgPath = path.join(dir, 'package.json');
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { type?: string };
        return pkg.type === 'module';
      } catch { break; }
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return false;
}

function buildCacheFromLockfile(lock: LockfileData | null): Map<string, ScanCacheEntry> {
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

function buildTyposquatOptions(config: WardenConfig): TyposquatOptions {
  return {
    allowlist: config.typosquatAllowlist ? new Set(config.typosquatAllowlist) : undefined,
    maxDistance: config.typosquatMaxDistance,
  };
}

function detectPackageManager(projectDir: string): 'npm' | 'pnpm' | 'yarn' {
  if (fs.existsSync(path.join(projectDir, 'pnpm-lock.yaml'))) return 'pnpm';
  if (fs.existsSync(path.join(projectDir, 'yarn.lock'))) return 'yarn';
  return 'npm';
}

// ─── status ──────────────────────────────────────────────────────────────────

program
  .command('status')
  .description('Show approval status of all packages (reads lockfile, no rescan)')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .action((opts: { dir: string }) => {
    const projectDir    = path.resolve(opts.dir);
    const lockfile      = readLockfile(projectDir);

    if (!lockfile) {
      console.error(chalk.red('Error: No warden.lock.json found.'));
      console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
      process.exit(2);
    }

    printStatus(lockfile);
  });

// ─── audit ───────────────────────────────────────────────────────────────────

program
  .command('audit')
  .description('Show capability breakdown across all packages, grouped by risk level')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--json', 'Output raw JSON')
  .option('--fix', 'Auto-approve low-risk pending packages (only env-access and/or filesystem-read)')
  .action((opts: { dir: string; json: boolean; fix: boolean }) => {
    const projectDir    = path.resolve(opts.dir);
    const lockfile      = readLockfile(projectDir);

    if (!lockfile) {
      console.error(chalk.red('Error: No warden.lock.json found.'));
      console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
      process.exit(2);
    }

    if (opts.json) {
      const byCapability: Record<string, string[]> = {};
      const lifecycleScriptPackages: string[]       = [];
      const unsandboxedPackages: string[]           = [];
      const typosquatPackages: string[]             = [];
      const evasionPackages: string[]                = [];
      const unanalyzablePackages: string[]           = [];

      for (const [key, policy] of Object.entries(lockfile.packages)) {
        for (const cap of policy.capabilities) {
          if (!byCapability[cap]) byCapability[cap] = [];
          byCapability[cap].push(key);
        }
        if ((policy.lifecycleScripts?.length ?? 0) > 0) lifecycleScriptPackages.push(key);
        if (policy.status === 'unsandboxed') unsandboxedPackages.push(key);
        if (policy.typosquatOf) typosquatPackages.push(key);
        if ((policy.evasionPatterns?.length ?? 0) > 0) evasionPackages.push(key);
        if (policy.unanalyzable) unanalyzablePackages.push(key);
      }

      console.log(JSON.stringify({
        total: Object.keys(lockfile.packages).length,
        byCapability,
        lifecycleScriptPackages,
        unsandboxedPackages,
        typosquatPackages,
        evasionPackages,
        unanalyzablePackages,
      }, null, 2));
    } else {
      printAudit(lockfile);
    }

    if (opts.fix) {
      const LOW_RISK_ONLY = new Set(['env-access', 'filesystem-read']);
      const toFix = Object.entries(lockfile.packages).filter(([, p]) => {
        if (p.status !== 'pending-review') return false;
        // A typosquat match or a risky life-cycle script is never "low-risk" regardless
        // of declared capabilities — a zero-capability package otherwise passes
        // `[].every(...)` vacuously.
        if (p.typosquatOf) return false;
        if ((p.lifecycleScriptRisks ?? []).length > 0) return false;
        if ((p.evasionPatterns ?? []).length > 0) return false;
        return p.capabilities.every(c => LOW_RISK_ONLY.has(c));
      });

      if (toFix.length === 0) {
        console.log(chalk.dim('\n  --fix: No low-risk pending packages to auto-approve.'));
        return;
      }

      for (const [, entry] of toFix) {
        entry.status = 'approved';
        delete entry.note;
      }

      lockfile.generatedAt = new Date().toISOString();
      writeLockfile(projectDir, lockfile);
      console.log(chalk.green(`\n  --fix: Auto-approved ${toFix.length} low-risk package(s).`));
    }
  });

// ─── life-cycle script helpers (shared by `install --lifecycle` and `inspect-script`) ──

const LIFECYCLE_SCRIPT_NAMES = ['preinstall', 'install', 'postinstall'];

// Matches a life-cycle script that is a direct `node <file>` invocation (optionally
// with node flags), e.g. "node install.js" or "node --no-warnings ./scripts/setup.cjs".
// Anything else (shell pipelines, node-gyp, prebuilt binary installers, npm-run-all, ...)
// runs outside Node's module system, so Warden's require/import hooks cannot see it.
const NODE_FILE_SCRIPT_RE = /^\s*node\s+(?:--[\w-]+(?:=\S+)?\s+)*(["']?)([^\s"']+\.(?:c?js|mjs))\1(?:\s|$)/;

type LifecycleMode = 'observe' | 'sandbox' | 'block';
const LIFECYCLE_MODES: LifecycleMode[] = ['observe', 'sandbox', 'block'];

interface LifecycleScriptOutcome {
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
async function runLifecycleScript(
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

  const enforce    = mode === 'sandbox';
  const result       = await executeUnderWarden(entryFile, {
    lockfile,
    enforce,
    profile: 'default' as import('./runtime/moduleLoaderHook').Profile,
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
async function promptLifecycleDecision(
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
async function runLifecycleScriptsForProject(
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
      entry.lifecycleViolations    = [...allViolations] as import('./analyzer/capabilityMap').Capability[];
      const note                    = `Life-cycle script triggered capability(ies) under --lifecycle ${mode}: ${[...allViolations].join(', ')} — re-review required.`;
      entry.note                    = entry.note ? `${entry.note} ${note}` : note;
      if (entry.status === 'approved') entry.status = 'pending-review';
    }
  }
}

// ─── install ─────────────────────────────────────────────────────────────────

program
  .command('install [packages...]')
  .description('Run npm install then automatically scan and show packages needing approval')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--approve-all', 'Auto-approve all new packages after install (skips review prompt)')
  .option(
    '--lifecycle <mode>',
    `Intercept life-cycle scripts instead of letting them run unmonitored: ${LIFECYCLE_MODES.join(', ')}. ` +
    'Omit entirely to keep today\'s behaviour (scripts run exactly as npm/pnpm/yarn would, unmonitored).',
  )
  .option('--lifecycle-timeout <ms>', 'Kill a life-cycle script that runs longer than this many milliseconds', '30000')
  .allowUnknownOption()
  .action(async (pkgArgs: string[], opts: { dir: string; approveAll: boolean; lifecycle?: string; lifecycleTimeout: string }, cmd) => {
    const projectDir    = path.resolve(opts.dir);
    const config        = readConfig(projectDir);
    const approveAll    = opts.approveAll || (config.autoApprove ?? false);

    const lifecycleMode = (opts.lifecycle ?? config.lifecyclePolicy) as LifecycleMode | undefined;
    if (lifecycleMode && !LIFECYCLE_MODES.includes(lifecycleMode)) {
      console.error(chalk.red(`Error: Invalid --lifecycle value "${lifecycleMode}". Valid values: ${LIFECYCLE_MODES.join(', ')}`));
      process.exit(2);
    }
    const lifecycleTimeoutMs = parseInt(opts.lifecycleTimeout, 10) || 30000;

    const pm             = detectPackageManager(projectDir);
    const unknownArgs    = cmd.args.filter((a: string) => !pkgArgs.includes(a));
    const pmArgs         = ['install', ...pkgArgs, ...unknownArgs];
    // --ignore-scripts is supported identically by npm, pnpm, and classic Yarn — suppress
    // automatic script execution entirely so Warden can run each one under its own policy.
    if (lifecycleMode) pmArgs.push('--ignore-scripts');

    console.log(chalk.bold(`\nWarden install — running ${pm} ${pmArgs.join(' ')}\n`));

    const result = spawnSync(pm, pmArgs, {
      cwd: projectDir,
      stdio: 'inherit',
      shell: false,
    });

    if (result.status !== 0) {
      console.error(chalk.red(`\nError: ${pm} install failed.`));
      process.exit(result.status ?? 1);
    }

    // Rescan node_modules
    const nodeModulesDir = path.join(projectDir, 'node_modules');
    if (!fs.existsSync(nodeModulesDir)) {
      console.error(chalk.red('Error: No node_modules found after install.'));
      process.exit(1);
    }

    console.log(chalk.bold('\nWarden install — scanning for new capabilities...\n'));

    const existing    = readLockfile(projectDir);
    const cache       = buildCacheFromLockfile(existing);
    const results = await scanProject(
      projectDir,
      cache,
      (done, total, pkg) => printProgress(done, total, pkg),
      true,
      undefined,
      buildTyposquatOptions(config),
    );

    const newPolicies    = buildPolicyMap(results);
    const merged         = mergeLockfile(existing, newPolicies);
    writeLockfile(projectDir, merged);

    if (lifecycleMode) {
      await runLifecycleScriptsForProject(nodeModulesDir, merged, lifecycleMode, lifecycleTimeoutMs);
      merged.generatedAt = new Date().toISOString();
      writeLockfile(projectDir, merged);
    }

    const newPending = Object.entries(merged.packages).filter(([, p]) => p.status === 'pending-review');

    if (newPending.length === 0) {
      console.log(chalk.green('\n  All packages approved — no review needed.'));
      return;
    }

    if (approveAll) {
      for (const [key, entry] of newPending) {
        entry.status = 'approved';
        delete entry.note;
        console.log(`  ${chalk.green('+')} Auto-approved ${chalk.bold(key)}`);
      }
      merged.generatedAt = new Date().toISOString();
      writeLockfile(projectDir, merged);
      console.log(chalk.green(`\n  ${newPending.length} package(s) auto-approved.`));
    } else {
      console.log(chalk.yellow(`\n  ${newPending.length} package(s) need review before you can use --enforce:`));
      for (const [key, p] of newPending) {
        const caps = p.capabilities.join(', ') || 'none';
        console.log(`    ${chalk.yellow('-')} ${chalk.bold(key)}  ${chalk.dim(`[${caps}]`)}`);
        if (p.note) console.log(`      ${chalk.dim(p.note)}`);
      }
      console.log(chalk.dim('\n  Run `warden approve --all` to approve all, or `warden approve <package>` individually.'));
    }
  });

// ─── update ──────────────────────────────────────────────────────────────────

program
  .command('update [packages...]')
  .description('Run npm update then automatically scan and show packages needing approval')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--approve-all', 'Auto-approve all changed packages after update (skips review prompt)')
  .allowUnknownOption()
  .action(async (pkgArgs: string[], opts: { dir: string; approveAll: boolean }, cmd) => {
    const projectDir    = path.resolve(opts.dir);
    const config        = readConfig(projectDir);
    const approveAll    = opts.approveAll || (config.autoApprove ?? false);

    const pm             = detectPackageManager(projectDir);
    const unknownArgs    = cmd.args.filter((a: string) => !pkgArgs.includes(a));
    const pmArgs         = ['update', ...pkgArgs, ...unknownArgs];

    console.log(chalk.bold(`\nWarden update — running ${pm} ${pmArgs.join(' ')}\n`));

    const result = spawnSync(pm, pmArgs, {
      cwd: projectDir,
      stdio: 'inherit',
      shell: false,
    });

    if (result.status !== 0) {
      console.error(chalk.red(`\nError: ${pm} update failed.`));
      process.exit(result.status ?? 1);
    }

    const nodeModulesDir = path.join(projectDir, 'node_modules');
    if (!fs.existsSync(nodeModulesDir)) {
      console.error(chalk.red('Error: No node_modules found after update.'));
      process.exit(1);
    }

    console.log(chalk.bold('\nWarden update — scanning for capability changes...\n'));

    const existing    = readLockfile(projectDir);
    const cache       = buildCacheFromLockfile(existing);
    const results = await scanProject(
      projectDir,
      cache,
      (done, total, pkg) => printProgress(done, total, pkg),
      true,
      undefined,
      buildTyposquatOptions(config),
    );

    const newPolicies    = buildPolicyMap(results);
    const merged         = mergeLockfile(existing, newPolicies);
    writeLockfile(projectDir, merged);

    const newPending = Object.entries(merged.packages).filter(([, p]) => p.status === 'pending-review');

    if (newPending.length === 0) {
      console.log(chalk.green('\n  All packages approved — no capability changes detected.'));
      return;
    }

    if (approveAll) {
      for (const [key, entry] of newPending) {
        entry.status = 'approved';
        delete entry.note;
        console.log(`  ${chalk.green('+')} Auto-approved ${chalk.bold(key)}`);
      }
      merged.generatedAt = new Date().toISOString();
      writeLockfile(projectDir, merged);
      console.log(chalk.green(`\n  ${newPending.length} package(s) auto-approved.`));
    } else {
      console.log(chalk.yellow(`\n  ${newPending.length} package(s) have new or changed capabilities:`));
      for (const [key, p] of newPending) {
        const caps = p.capabilities.join(', ') || 'none';
        console.log(`    ${chalk.yellow('-')} ${chalk.bold(key)}  ${chalk.dim(`[${caps}]`)}`);
        if (p.note) console.log(`      ${chalk.dim(p.note)}`);
      }
      console.log(chalk.dim('\n  Run `warden diff` to see details, then `warden approve <package>` to approve.'));
    }
  });

// ─── explain ─────────────────────────────────────────────────────────────────

program
  .command('explain <pkg>')
  .description('Show which files and lines triggered each capability for a package')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--json', 'Output raw JSON')
  .action((pkgArg: string, opts: { dir: string; json: boolean }) => {
    const projectDir        = path.resolve(opts.dir);
    const nodeModulesDir    = path.join(projectDir, 'node_modules');

    if (!fs.existsSync(nodeModulesDir)) {
      console.error(chalk.red(`Error: No node_modules at ${nodeModulesDir}`));
      console.error(chalk.dim('  Run `npm install` (or `pnpm install` / `yarn`) first.'));
      process.exit(2);
    }

    const result = explainPackage(nodeModulesDir, pkgArg);

    if (opts.json) {
      console.log(JSON.stringify(result, null, 2));
      return;
    }

    printExplain(result);
  });

program
  .command('inspect-script <pkg> [script]')
  .description("Review (and sandbox-run when possible) a package's npm life-cycle script before approving it")
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--enforce', 'Block capability violations instead of just logging them')
  .option('--profile <profile>', 'Policy profile: strict, default, or lenient')
  .option('--timeout <ms>', 'Kill the script if it runs longer than this many milliseconds')
  .option(
    '--lifecycle <mode>',
    `Apply a full life-cycle policy instead of just --enforce: ${LIFECYCLE_MODES.join(', ')}. ` +
    "'block' refuses to run without prior approval and offers an allow-once/allow-always/skip decision, " +
    'same as `warden install --lifecycle`.',
  )
  .action(async (
    pkgArg: string,
    scriptArg: string | undefined,
    opts: { dir: string; enforce: boolean; profile?: string; timeout?: string; lifecycle?: string },
  ) => {
    const projectDir        = path.resolve(opts.dir);
    const nodeModulesDir    = path.join(projectDir, 'node_modules');

    if (!fs.existsSync(nodeModulesDir)) {
      console.error(chalk.red(`Error: No node_modules at ${nodeModulesDir}`));
      console.error(chalk.dim('  Run `npm install` (or `pnpm install` / `yarn`) first.'));
      process.exit(2);
    }

    const pkgDir = pkgArg.startsWith('@')
      ? path.join(nodeModulesDir, ...pkgArg.split('/'))
      : path.join(nodeModulesDir, pkgArg);

    let pkgJson: { name?: string; version?: string; scripts?: Record<string, string> };
    try {
      pkgJson = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'));
    } catch {
      console.error(chalk.red(`Error: Could not read package.json for "${pkgArg}" under ${nodeModulesDir}.`));
      process.exit(2);
    }

    const scripts = pkgJson.scripts ?? {};

    let targets: string[];
    if (scriptArg) {
      if (!LIFECYCLE_SCRIPT_NAMES.includes(scriptArg)) {
        console.error(chalk.red(`Error: "${scriptArg}" is not a life-cycle script. Valid values: ${LIFECYCLE_SCRIPT_NAMES.join(', ')}`));
        process.exit(2);
      }
      if (!scripts[scriptArg]) {
        console.error(chalk.red(`Error: ${pkgArg} does not declare a "${scriptArg}" script.`));
        process.exit(2);
      }
      targets = [scriptArg];
    } else {
      targets = LIFECYCLE_SCRIPT_NAMES.filter(s => !!scripts[s]);
      if (targets.length === 0) {
        console.log(chalk.green(`\n  ${pkgArg} declares no life-cycle scripts (preinstall/install/postinstall) — nothing to inspect.`));
        return;
      }
    }

    const lockfile = readLockfile(projectDir);
    if (!lockfile) {
      console.error(chalk.red('Error: No warden.lock.json found.'));
      console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
      process.exit(2);
    }

    const config       = readConfig(projectDir);
    const profile      = (opts.profile ?? config.profile ?? 'default') as import('./runtime/moduleLoaderHook').Profile;
    const timeoutMs    = opts.timeout ? parseInt(opts.timeout, 10) : 0;

    const lifecycleMode = opts.lifecycle as LifecycleMode | undefined;
    if (lifecycleMode && !LIFECYCLE_MODES.includes(lifecycleMode)) {
      console.error(chalk.red(`Error: Invalid --lifecycle value "${lifecycleMode}". Valid values: ${LIFECYCLE_MODES.join(', ')}`));
      process.exit(2);
    }

    let anyFailed = false;
    const pkgKey = Object.keys(lockfile.packages).find(k => k.slice(0, k.lastIndexOf('@')) === pkgArg);

    for (const scriptName of targets) {
      const command = scripts[scriptName];
      console.log('');
      console.log(chalk.bold.underline(`Warden Inspect: ${pkgArg} — ${scriptName}`));
      console.log(chalk.dim(`  Command: ${command}`));

      if (lifecycleMode) {
        const entry       = pkgKey ? lockfile.packages[pkgKey] : undefined;
        let outcome         = await runLifecycleScript(
          command, pkgDir, lifecycleMode, entry?.lifecycleApproved ?? false, lockfile, timeoutMs,
          `Inspecting (${lifecycleMode}): ${pkgArg} ${scriptName}`,
        );

        if (outcome.requiresDecision) {
          const decision = await promptLifecycleDecision(pkgArg, scriptName, command, outcome);
          if (decision === 'skip') {
            console.log(chalk.yellow(`  Skipped — no decision to run it.`));
            continue;
          }
          if (decision === 'allow-always' && entry) entry.lifecycleApproved = true;
          if (outcome.sandboxable && !outcome.entryNotFound) {
            outcome = await runLifecycleScript(
              command, pkgDir, 'sandbox', true, lockfile, timeoutMs,
              `Inspecting (${lifecycleMode}): ${pkgArg} ${scriptName}`,
            );
          } else if (!outcome.entryNotFound) {
            console.log(chalk.dim(`  Running un-sandboxable command directly, with no protection: ${command}`));
            spawnSync(command, { cwd: pkgDir, stdio: 'inherit', shell: true, timeout: timeoutMs || undefined });
          }
          if (entry && decision === 'allow-always') writeLockfile(projectDir, lockfile);
        }

        if (outcome.violations.length > 0) {
          console.log(chalk.red.bold(`  Observed capability(ies): ${outcome.violations.join(', ')}`));
          anyFailed = true;
        } else if (outcome.ran) {
          console.log(chalk.green('  No capability violations observed.'));
        }
        continue;
      }

      const match = NODE_FILE_SCRIPT_RE.exec(command);
      if (!match) {
        console.log(chalk.yellow('  Cannot be sandboxed automatically — not a direct `node <file>.js` invocation.'));
        const risks = analyzeLifecycleScriptRisk(command);
        if (risks.length > 0) {
          console.log(chalk.red.bold('  Risk patterns found in this command:'));
          for (const risk of risks) console.log(`    ${chalk.red('-')} ${risk}`);
        } else {
          console.log(chalk.dim('  No known risk patterns matched — this is not a guarantee the command is safe.'));
        }
        console.log(chalk.dim('  Review the command above manually before approving this package.'));
        continue;
      }

      const entryFile = path.resolve(pkgDir, match[2]);
      if (!fs.existsSync(entryFile)) {
        console.log(chalk.yellow(`  Cannot be sandboxed — resolved entry file not found: ${entryFile}`));
        continue;
      }

      const result = await executeUnderWarden(entryFile, {
        lockfile,
        enforce: opts.enforce,
        profile,
        timeoutMs,
        json: false,
        onViolationAction: 'log',
        stack: false,
        label: `Inspecting ${pkgArg} — ${scriptName} (${command})`,
      });
      if (result.exitCode !== 0) anyFailed = true;
    }

    console.log('');
    process.exit(anyFailed ? 1 : 0);
  });

// ─── probe ───────────────────────────────────────────────────────────────────

/** Resolve a package's real entry file from its node_modules directory, the way Node itself would. */
function resolvePackageEntryFile(nodeModulesDir: string, pkgName: string): string | null {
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

interface ProbeOutcome {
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
async function probeOnePackage(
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
    profile: 'default' as import('./runtime/moduleLoaderHook').Profile,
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
function applyProbeOutcome(lockfile: LockfileData, key: string, outcome: ProbeOutcome): boolean {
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

program
  .command('probe [pkg]')
  .description('Observe which capabilities a package actually triggers when its real entry point is loaded (not a full-coverage guarantee — see README)')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--all', 'Probe every package in the lockfile, one at a time, each in its own process')
  .option('--enforce', 'Block on the first observed violation instead of just logging it')
  .option('--timeout <ms>', 'Kill a probe that runs longer than this many milliseconds', '10000')
  .option('--json', 'Output machine-readable JSON')
  .action(async (pkgArg: string | undefined, opts: { dir: string; all: boolean; enforce: boolean; timeout: string; json: boolean }) => {
    const projectDir    = path.resolve(opts.dir);
    const lockfile      = readLockfile(projectDir);

    if (!lockfile) {
      console.error(chalk.red('Error: No warden.lock.json found.'));
      console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
      process.exit(2);
    }

    if (!opts.all && !pkgArg) {
      console.error(chalk.red('Error: Specify a package name or use --all.'));
      console.error(chalk.dim('  Examples: warden probe axios   or   warden probe --all'));
      process.exit(2);
    }

    const timeoutMs = parseInt(opts.timeout, 10) || 10000;

    if (!opts.json) {
      console.log('');
      console.log(chalk.bold.underline('Warden Probe'));
      console.log(chalk.dim('  Loads each package\'s real entry point and observes what it actually touches.'));
      console.log(chalk.dim('  This executes third-party code — it is a runtime sample, not a security proof.'));
      console.log('');
    }

    let outcomes: ProbeOutcome[];
    let anyChanged = false;

    if (opts.all) {
      // One subprocess per package: a fresh require cache and SES/lockdown state each
      // time, a per-package timeout that can't be defeated by a hung/looping package,
      // and immunity to one probed package calling process.exit() and killing the sweep.
      const cliScript    = process.argv[1];
      const names         = [...new Set(Object.keys(lockfile.packages).map(k => k.slice(0, k.lastIndexOf('@'))))];
      outcomes            = [];

      for (const name of names) {
        if (!opts.json) process.stdout.write(chalk.dim(`  probing ${name}...`));
        const args = [cliScript, 'probe', name, '--dir', projectDir, '--json', '--timeout', String(timeoutMs)];
        if (opts.enforce) args.push('--enforce');
        const spawned = spawnSync(process.execPath, args, { encoding: 'utf8', timeout: timeoutMs + 5000 });
        let outcome: ProbeOutcome;
        try {
          outcome = JSON.parse(spawned.stdout) as ProbeOutcome;
        } catch {
          outcome = { name, resolvable: false, error: spawned.stderr?.trim() || 'probe subprocess failed or timed out', observedCapabilities: [], violations: [] };
        }
        outcomes.push(outcome);
        if (!opts.json) console.log(outcome.resolvable ? chalk.dim(' done') : chalk.yellow(' skipped'));
      }
    } else {
      outcomes = [await probeOnePackage(projectDir, pkgArg!, lockfile, opts.enforce, timeoutMs)];
    }

    for (const outcome of outcomes) {
      const key = Object.keys(lockfile.packages).find(k => k.slice(0, k.lastIndexOf('@')) === outcome.name);
      if (key && applyProbeOutcome(lockfile, key, outcome)) anyChanged = true;
    }

    if (anyChanged) {
      lockfile.generatedAt = new Date().toISOString();
      writeLockfile(projectDir, lockfile);
    }

    if (opts.json) {
      console.log(JSON.stringify(opts.all ? { outcomes, lockfileUpdated: anyChanged } : outcomes[0], null, 2));
      const anyUndeclared = outcomes.some(o => {
        const key = Object.keys(lockfile.packages).find(k => k.slice(0, k.lastIndexOf('@')) === o.name);
        const staticCaps = new Set(key ? lockfile.packages[key].capabilities : []);
        return o.observedCapabilities.some(c => !staticCaps.has(c));
      });
      process.exit(anyUndeclared ? 1 : 0);
    }

    console.log('');
    let anyUndeclared = false;
    for (const outcome of outcomes) {
      if (!outcome.resolvable) {
        console.log(`  ${chalk.yellow('~')} ${chalk.bold(outcome.name)}  ${chalk.dim(outcome.error ?? 'not resolvable')}`);
        continue;
      }
      const key          = Object.keys(lockfile.packages).find(k => k.slice(0, k.lastIndexOf('@')) === outcome.name);
      const staticCaps    = new Set(key ? lockfile.packages[key].capabilities : []);
      const undeclared     = outcome.observedCapabilities.filter(c => !staticCaps.has(c));
      if (undeclared.length > 0) anyUndeclared = true;

      if (outcome.observedCapabilities.length === 0) {
        console.log(`  ${chalk.green('+')} ${chalk.bold(outcome.name)}  ${chalk.dim('no capabilities observed')}`);
      } else {
        const capStr = outcome.observedCapabilities.map(formatCapability).join('  ');
        console.log(`  ${undeclared.length > 0 ? chalk.red('!') : chalk.green('+')} ${chalk.bold(outcome.name)}  ${capStr}`);
        if (undeclared.length > 0) {
          console.log(`      ${chalk.red(`undeclared by static scan: ${undeclared.join(', ')} — forced back to pending-review`)}`);
        }
      }
    }

    console.log('');
    if (anyChanged) {
      console.log(chalk.yellow(`  ${LOCKFILE_NAME} updated with observed capabilities.`));
    }
    console.log('');

    process.exit(anyUndeclared ? 1 : 0);
  });

// ─── unapprove ───────────────────────────────────────────────────────────────

program
  .command('unapprove [packages...]')
  .description('Revert packages back to pending-review status (removes approval)')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--all', 'Unapprove all currently approved packages')
  .action((pkgArgs: string[], opts: { dir: string; all: boolean }) => {
    const projectDir    = path.resolve(opts.dir);
    const lockfile      = readLockfile(projectDir);

    if (!lockfile) {
      console.error(chalk.red('Error: No warden.lock.json found.'));
      console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
      process.exit(2);
    }

    if (!opts.all && pkgArgs.length === 0) {
      console.error(chalk.red('Error: Specify package name(s) or use --all.'));
      console.error(chalk.dim('  Examples: warden unapprove axios   or   warden unapprove --all'));
      process.exit(2);
    }

    let keysToUnapprove: string[];

    if (opts.all) {
      keysToUnapprove = Object.entries(lockfile.packages)
        .filter(([, p]) => p.status === 'approved')
        .map(([k]) => k);
    } else {
      keysToUnapprove = pkgArgs.flatMap(arg => {
        const exact = lockfile.packages[arg] ? [arg] : [];
        if (exact.length > 0) return exact;
        return Object.keys(lockfile.packages).filter(k => {
          const i = k.lastIndexOf('@');
          return k.slice(0, i) === arg;
        });
      });
    }

    if (keysToUnapprove.length === 0) {
      console.log(chalk.dim('\n  Nothing to unapprove.'));
      return;
    }

    console.log('');
    let count = 0;
    for (const key of keysToUnapprove) {
      const entry = lockfile.packages[key];
      if (!entry) continue;
      if (entry.status === 'unsandboxed') {
        console.log(chalk.dim(`  !  Skipping ${chalk.bold(key)} (native addon — unsandboxed status cannot be changed)`));
        continue;
      }
      entry.status = 'pending-review';
      delete entry.allowedCapabilities;
      delete entry.deniedCapabilities;
      delete entry.note;
      console.log(`  ${chalk.yellow('-')} ${chalk.bold(key)}  ${chalk.dim('approved -> pending-review')}`);
      count++;
    }

    if (count > 0) {
      lockfile.generatedAt = new Date().toISOString();
      writeLockfile(projectDir, lockfile);
      console.log(chalk.yellow(`\n  ${count} package(s) set to pending-review — ${LOCKFILE_NAME} updated.`));
    }
  });

// ─── graph ───────────────────────────────────────────────────────────────────

program
  .command('graph [pkg]')
  .description('Show the dependency tree with capability annotations')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--depth <n>', 'Maximum depth to display (default: 3)', '3')
  .option('--json', 'Output raw JSON')
  .action((pkgArg: string | undefined, opts: { dir: string; depth: string; json: boolean }) => {
    const projectDir        = path.resolve(opts.dir);
    const nodeModulesDir    = path.join(projectDir, 'node_modules');
    const lockfile          = readLockfile(projectDir);

    if (!lockfile) {
      console.error(chalk.red('Error: No warden.lock.json found.'));
      console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
      process.exit(2);
    }

    if (!fs.existsSync(nodeModulesDir)) {
      console.error(chalk.red(`Error: No node_modules at ${nodeModulesDir}`));
      console.error(chalk.dim('  Run `npm install` (or `pnpm install` / `yarn`) first.'));
      process.exit(2);
    }

    const graph       = buildDepGraph(nodeModulesDir, lockfile);
    const maxDepth    = parseInt(opts.depth, 10) || 3;

    if (opts.json) {
      const obj: Record<string, unknown> = {};
      for (const [key, node] of graph) {
        obj[key] = { capabilities: node.capabilities, deps: node.deps };
      }
      console.log(JSON.stringify(obj, null, 2));
      return;
    }

    let rootKeys: string[] = [];
    if (pkgArg) {
      rootKeys = Array.from(graph.keys()).filter(k => {
        const i = k.lastIndexOf('@');
        return k.slice(0, i) === pkgArg || k === pkgArg;
      });
      if (rootKeys.length === 0) {
        console.error(chalk.red(`Error: Package "${pkgArg}" not found in lockfile.`));
        process.exit(1);
      }
    }

    printDepGraph(graph, rootKeys, maxDepth);
  });

// ─── integrity ───────────────────────────────────────────────────────────────

const DEFAULT_TRUSTED_REGISTRIES = [
  'https://registry.npmjs.org/',
  'https://registry.yarnpkg.com/',
];

interface IntegrityIssue {
  package: string;
  issue: string;
}

/** Locate the lockfile to check, preferring an explicit `--lockfile` choice. */
function findIntegrityLockfile(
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

function readIntegrityEntries(lockfile: { kind: LockfileKind; path: string }): LockfileIntegrityEntry[] {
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

program
  .command('integrity')
  .description('Check that all packages were installed from a trusted registry and have integrity hashes')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--lockfile <kind>', 'Which lockfile to check: auto (default), npm, pnpm, or yarn', 'auto')
  .option('--json', 'Output raw JSON')
  .action((opts: { dir: string; lockfile: string; json: boolean }) => {
    const projectDir = path.resolve(opts.dir);
    const config               = readConfig(projectDir);
    const trustedRegistries    = [...DEFAULT_TRUSTED_REGISTRIES, ...(config.registries ?? [])];
    const privateScopes        = config.privateScopes ?? [];

    const validLockfileKinds = ['auto', 'npm', 'pnpm', 'yarn'];
    if (!validLockfileKinds.includes(opts.lockfile)) {
      console.error(chalk.red(`Error: Invalid --lockfile value "${opts.lockfile}". Valid values: ${validLockfileKinds.join(', ')}`));
      process.exit(2);
    }

    const lockfile = findIntegrityLockfile(projectDir, opts.lockfile === 'auto' ? undefined : opts.lockfile);
    if (!lockfile) {
      console.error(chalk.red('Error: No package-lock.json, pnpm-lock.yaml, or yarn.lock found.'));
      console.error(chalk.dim('  Run `npm install` / `pnpm install` / `yarn install` first.'));
      process.exit(2);
    }

    let entries: LockfileIntegrityEntry[];
    try {
      entries = readIntegrityEntries(lockfile);
    } catch (err) {
      console.error(chalk.red(`Error: Could not parse ${path.basename(lockfile.path)}.`));
      console.error(chalk.dim(`  ${(err as Error).message}`));
      process.exit(2);
    }

    const issues: IntegrityIssue[]    = [];
    const checked: string[]           = [];

    for (const entry of entries) {
      const displayName = entry.version ? `${entry.name}@${entry.version}` : entry.name;
      checked.push(displayName);

      if (!entry.integrity) {
        issues.push({ package: displayName, issue: 'missing integrity hash — package may have been installed from a local path or git ref' });
        continue;
      }

      if (lockfile.kind !== 'pnpm' && entry.resolved && !trustedRegistries.some(registry => entry.resolved!.startsWith(registry))) {
        // pnpm-lock.yaml generally omits the registry URL for ordinary registry
        // packages (only tarball/git/local sources record one) — only npm/yarn
        // lockfiles always record it, so only those are checked against the allowlist.
        issues.push({ package: displayName, issue: `non-registry source: ${entry.resolved}` });
      }

      const matchedScope = privateScopes.find(scope => entry.name.startsWith(scope + '/') || entry.name === scope);
      if (matchedScope && entry.resolved && trustedRegistries.some(r => r.includes('registry.npmjs.org') && entry.resolved!.startsWith(r))) {
        issues.push({ package: displayName, issue: `scope confusion: "${matchedScope}" is configured as a private scope but resolved from the public npm registry` });
      }
    }

    if (opts.json) {
      console.log(JSON.stringify({ checked: checked.length, lockfile: lockfile.kind, issues }, null, 2));
      process.exit(issues.length > 0 ? 1 : 0);
    }

    console.log('');
    console.log(chalk.bold.underline('Warden Integrity Check'));
    console.log(`  Checked ${checked.length} packages from ${path.basename(lockfile.path)}`);
    console.log('');

    if (issues.length === 0) {
      console.log(chalk.green('  All packages installed from registry with valid integrity hashes.'));
    } else {
      console.log(chalk.red.bold(`  ${issues.length} package(s) with integrity concerns:`));
      console.log('');
      for (const issue of issues) {
        console.log(`  ${chalk.red('-')} ${chalk.bold(issue.package)}`);
        console.log(`    ${chalk.dim(issue.issue)}`);
      }
    }
    console.log('');

    process.exit(issues.length > 0 ? 1 : 0);
  });

// ─── ci ──────────────────────────────────────────────────────────────────────

interface CiIntegrityResult { checked: number; issues: Array<{ package: string; issue: string }>; }
interface CiVerifyResult { ok: boolean; violations: string[]; }
interface CiAuditResult {
  total: number;
  byCapability: Record<string, string[]>;
  lifecycleScriptPackages: string[];
  unsandboxedPackages: string[];
  typosquatPackages: string[];
  evasionPackages: string[];
  unanalyzablePackages: string[];
}

const CI_HIGH_RISK_CAPS = new Set(['network', 'process-spawn', 'dynamic-code', 'native-binding']);

/** Valid `--fail-on` check names, and which `CiAuditResult` list each one reads from
 *  (the lockfile as committed — same source `warden audit` already reports on). */
const CI_FAIL_ON_CHECKS = ['new-capability', 'lifecycle-script', 'typosquat', 'unanalyzable', 'native'] as const;
type CiFailOnCheck = typeof CI_FAIL_ON_CHECKS[number];

const CI_AUDIT_LIST_BY_CHECK: Record<Exclude<CiFailOnCheck, 'new-capability'>, keyof CiAuditResult> = {
  'lifecycle-script': 'lifecycleScriptPackages',
  'typosquat': 'typosquatPackages',
  'unanalyzable': 'unanalyzablePackages',
  'native': 'unsandboxedPackages',
};

/** Read `warden.lock.json` as it was committed at a given git ref (tag/commit/branch). */
function readLockfileAtRef(projectDir: string, ref: string): LockfileData | null {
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
function collectBaselineViolations(diff: DiffSummary, failOn: Set<CiFailOnCheck>): string[] {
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

program
  .command('ci')
  .description('Run integrity, verify, and audit together as a single CI gate (one exit code)')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--strict', 'Also fail on native addons and any declared life-cycle script (not just ones already flagged as risky)')
  .option(
    '--fail-on <check>',
    `Fail the gate on this check, from the committed lockfile: ${CI_FAIL_ON_CHECKS.join(', ')}. Repeatable. 'typosquat' is always enforced by \`warden verify\` regardless — listing it here is just explicit documentation of your policy.`,
    (value: string, previous: string[]) => previous.concat([value]),
    [] as string[],
  )
  .option('--baseline <ref>', 'Compare the current lockfile against the one committed at this git ref (tag/commit/branch); only NEW occurrences of a --fail-on check count')
  .option('--json', 'Output a single machine-readable JSON summary')
  .action((opts: { dir: string; strict: boolean; failOn: string[]; baseline?: string; json: boolean }) => {
    const projectDir    = path.resolve(opts.dir);
    const cliScript      = process.argv[1];
    const config         = readConfig(projectDir);

    const failOnInput = opts.failOn.length > 0 ? opts.failOn : (config.ci?.failOn ?? []);
    const invalidCheck = failOnInput.find(c => !CI_FAIL_ON_CHECKS.includes(c as CiFailOnCheck));
    if (invalidCheck) {
      console.error(chalk.red(`Error: Unknown --fail-on check "${invalidCheck}". Valid values: ${CI_FAIL_ON_CHECKS.join(', ')}`));
      process.exit(2);
    }
    const failOn = new Set(failOnInput as CiFailOnCheck[]);

    const baselineRef = opts.baseline ?? config.ci?.baseline;

    const runSubcommand = (name: string): { status: number; stdout: string; stderr: string } => {
      const result = spawnSync(process.execPath, [cliScript, name, '--dir', projectDir, '--json'], { encoding: 'utf8' });
      return { status: result.status ?? 2, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
    };

    // Skip the integrity gate entirely when there's no lockfile of any kind for
    // it to check (`warden integrity` itself understands npm, pnpm, and yarn).
    const hasAnyLockfile =
      fs.existsSync(path.join(projectDir, 'package-lock.json')) ||
      fs.existsSync(path.join(projectDir, 'node_modules', '.package-lock.json')) ||
      fs.existsSync(path.join(projectDir, 'pnpm-lock.yaml')) ||
      fs.existsSync(path.join(projectDir, 'yarn.lock'));

    let integrityStatus: 'ok' | 'failed' | 'skipped'    = 'skipped';
    let integrityResult: CiIntegrityResult | null       = null;
    let integrityError: string | null                   = null;

    if (hasAnyLockfile) {
      const { status, stdout, stderr } = runSubcommand('integrity');
      try {
        integrityResult    = JSON.parse(stdout) as CiIntegrityResult;
        integrityStatus    = status === 0 ? 'ok' : 'failed';
      } catch {
        integrityStatus    = 'failed';
        integrityError     = stderr.trim() || 'warden integrity did not produce valid output';
      }
    }

    const { stdout: verifyStdout, stderr: verifyStderr }    = runSubcommand('verify');
    let verifyResult: CiVerifyResult;
    let verifyError: string | null = null;
    try {
      verifyResult = JSON.parse(verifyStdout) as CiVerifyResult;
    } catch {
      verifyResult    = { ok: false, violations: [] };
      verifyError     = verifyStderr.trim() || 'warden verify did not produce valid output';
    }

    const { stdout: auditStdout }    = runSubcommand('audit');
    let auditResult: CiAuditResult | null = null;
    try {
      auditResult = JSON.parse(auditStdout) as CiAuditResult;
    } catch { /* audit is informational only — ignore parse failures */ }

    const highRiskCount = auditResult
      ? new Set(
          Object.entries(auditResult.byCapability)
            .filter(([cap]) => CI_HIGH_RISK_CAPS.has(cap))
            .flatMap(([, pkgs]) => pkgs),
        ).size
      : 0;

    const strictViolations: string[] = [];
    if (opts.strict && auditResult) {
      for (const key of auditResult.unsandboxedPackages) {
        strictViolations.push(`${key}: native addon (unsandboxed) — not allowed under --strict`);
      }
      for (const key of auditResult.lifecycleScriptPackages) {
        strictViolations.push(`${key}: declares an install-time life-cycle script — not allowed under --strict`);
      }
    }

    // --baseline: compare the committed lockfile against the one at a git ref.
    let baselineError: string | null       = null;
    let baselineSummary: DiffSummary | null = null;
    const baselineViolations: string[]      = [];

    if (baselineRef) {
      const baselineLock    = readLockfileAtRef(projectDir, baselineRef);
      const currentLock     = readLockfile(projectDir);
      if (!baselineLock || !currentLock) {
        baselineError = `Could not read ${LOCKFILE_NAME} at ref "${baselineRef}" (or the current one) — make sure it's committed there.`;
      } else {
        baselineSummary = diffLockfiles(baselineLock, currentLock);
        // Only gates the build when combined with --fail-on; used alone, --baseline is
        // purely informational (shows drift without failing anything).
        baselineViolations.push(...collectBaselineViolations(baselineSummary, failOn));
      }
    }

    // --fail-on: granular checks against the committed lockfile (same source `warden
    // audit` reports on). 'typosquat' is already unconditionally enforced by `verify`
    // itself (see policy/lockfile.ts), so listing it here never changes the outcome —
    // it's accepted anyway so a team's CI config can spell out its full policy explicitly.
    //
    // When --baseline is also given, this unconditional check is skipped — a baseline's
    // whole point is to grandfather in pre-existing issues and only gate on what's NEW,
    // which `baselineViolations` above already covers using the same --fail-on set.
    const failOnViolations: string[] = [];
    if (auditResult && !baselineRef) {
      for (const check of failOn) {
        if (check === 'new-capability') continue; // sourced from verify's own violations below
        const list = auditResult[CI_AUDIT_LIST_BY_CHECK[check]] as string[];
        for (const key of list) {
          failOnViolations.push(`${key}: ${check} — not allowed under --fail-on ${check}`);
        }
      }
      if (failOn.has('new-capability')) {
        for (const v of verifyResult.violations) {
          if (v.includes('new capabilities detected')) failOnViolations.push(v);
        }
      }
    }

    const ok = integrityStatus !== 'failed'
      && verifyResult.ok
      && strictViolations.length === 0
      && failOnViolations.length === 0
      && !baselineError
      && baselineViolations.length === 0;

    if (opts.json) {
      console.log(JSON.stringify({
        ok,
        integrity: integrityStatus === 'skipped' ? null : { ok: integrityStatus === 'ok', ...integrityResult, error: integrityError },
        verify: { ...verifyResult, error: verifyError },
        audit: auditResult ? { total: auditResult.total, highRisk: highRiskCount } : null,
        strict: opts.strict ? { ok: strictViolations.length === 0, violations: strictViolations } : null,
        failOn: failOn.size > 0 ? {
          checks: [...failOn],
          ok: failOnViolations.length === 0,
          violations: failOnViolations,
          appliedViaBaseline: Boolean(baselineRef),
        } : null,
        baseline: baselineRef ? {
          ref: baselineRef,
          ok: !baselineError && baselineViolations.length === 0,
          error: baselineError,
          violations: baselineViolations,
          summary: baselineSummary ? {
            newPackages: baselineSummary.newPackages,
            removedPackages: baselineSummary.removedPackages,
            packagesWithNewCapabilities: baselineSummary.packagesWithNewCapabilities,
            packagesWithNewRiskFlags: baselineSummary.packagesWithNewRiskFlags,
          } : null,
        } : null,
      }, null, 2));
      process.exit(ok ? 0 : 1);
    }

    console.log('');
    console.log(chalk.bold.underline('Warden CI'));
    console.log('');

    if (integrityStatus === 'skipped') {
      console.log(`  ${chalk.dim('~')} integrity   ${chalk.dim('skipped — no package-lock.json, pnpm-lock.yaml, or yarn.lock found')}`);
    } else if (integrityStatus === 'ok') {
      console.log(`  ${chalk.green('+')} integrity   ${chalk.green('ok')} ${chalk.dim(`(${integrityResult?.checked ?? 0} package(s) checked)`)}`);
    } else if (integrityError) {
      console.log(`  ${chalk.red('x')} integrity   ${chalk.red(integrityError)}`);
    } else {
      console.log(`  ${chalk.red('x')} integrity   ${chalk.red(`${integrityResult?.issues.length ?? 0} issue(s)`)}`);
      for (const issue of integrityResult?.issues ?? []) {
        console.log(`      ${chalk.red('-')} ${issue.package}: ${issue.issue}`);
      }
    }

    if (verifyError) {
      console.log(`  ${chalk.red('x')} verify      ${chalk.red(verifyError)}`);
    } else if (verifyResult.ok) {
      console.log(`  ${chalk.green('+')} verify      ${chalk.green('ok')}`);
    } else {
      console.log(`  ${chalk.red('x')} verify      ${chalk.red(`${verifyResult.violations.length} violation(s)`)}`);
      for (const v of verifyResult.violations) {
        console.log(`      ${chalk.red('-')} ${v}`);
      }
    }

    if (auditResult) {
      const riskLabel = highRiskCount > 0 ? chalk.yellow(`${highRiskCount} high-risk`) : chalk.green('0 high-risk');
      console.log(`  ${chalk.cyan('i')} audit       ${auditResult.total} package(s) scanned, ${riskLabel}`);
    }

    if (opts.strict) {
      if (strictViolations.length === 0) {
        console.log(`  ${chalk.green('+')} strict      ${chalk.green('ok')}`);
      } else {
        console.log(`  ${chalk.red('x')} strict      ${chalk.red(`${strictViolations.length} violation(s)`)}`);
        for (const v of strictViolations) {
          console.log(`      ${chalk.red('-')} ${v}`);
        }
      }
    }

    if (failOn.size > 0 && !baselineRef) {
      const label = `fail-on [${[...failOn].join(', ')}]`;
      if (failOnViolations.length === 0) {
        console.log(`  ${chalk.green('+')} ${label}  ${chalk.green('ok')}`);
      } else {
        console.log(`  ${chalk.red('x')} ${label}  ${chalk.red(`${failOnViolations.length} violation(s)`)}`);
        for (const v of failOnViolations) {
          console.log(`      ${chalk.red('-')} ${v}`);
        }
      }
    } else if (failOn.size > 0 && baselineRef) {
      console.log(chalk.dim(`  ~ fail-on [${[...failOn].join(', ')}]  applied against --baseline below (pre-existing issues are grandfathered in)`));
    }

    if (baselineRef) {
      if (baselineError) {
        console.log(`  ${chalk.red('x')} baseline    ${chalk.red(baselineError)}`);
      } else if (baselineViolations.length === 0) {
        console.log(`  ${chalk.green('+')} baseline    ${chalk.green('ok')} ${chalk.dim(`(vs ${baselineRef})`)}`);
        if (baselineSummary && (baselineSummary.newPackages > 0 || baselineSummary.packagesWithNewCapabilities > 0 || baselineSummary.packagesWithNewRiskFlags > 0)) {
          console.log(chalk.dim(`      ${baselineSummary.newPackages} new package(s), ${baselineSummary.packagesWithNewCapabilities} with new capabilities, ${baselineSummary.packagesWithNewRiskFlags} with new risk flags — none matched --fail-on`));
        }
      } else {
        console.log(`  ${chalk.red('x')} baseline    ${chalk.red(`${baselineViolations.length} violation(s) since ${baselineRef}`)}`);
        for (const v of baselineViolations) {
          console.log(`      ${chalk.red('-')} ${v}`);
        }
      }
    }

    console.log('');
    console.log(ok ? chalk.green.bold('  CI gate passed.') : chalk.red.bold('  CI gate failed.'));
    console.log('');

    process.exit(ok ? 0 : 1);
  });

// ─── report ──────────────────────────────────────────────────────────────────

program
  .command('report')
  .description('Generate a Markdown security report for the current lockfile')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--output <file>', 'Output file path (default: warden-report.md)', 'warden-report.md')
  .option('--format <fmt>', 'Output format (default: md)', 'md')
  .action((opts: { dir: string; output: string; format: string }) => {
    const projectDir    = path.resolve(opts.dir);
    const lockfile      = readLockfile(projectDir);

    if (!lockfile) {
      console.error(chalk.red('Error: No warden.lock.json found.'));
      console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
      process.exit(2);
    }

    const md         = generateMarkdownReport(lockfile);
    const outPath    = path.resolve(opts.output);
    fs.writeFileSync(outPath, md, 'utf8');
    console.log(chalk.green(`\n  Warden report written to ${outPath}`));
  });

// ─── watch ───────────────────────────────────────────────────────────────────

program
  .command('watch')
  .description('Watch node_modules for changes and auto-rescan on dependency updates')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .action(async (opts: { dir: string }) => {
    const projectDir        = path.resolve(opts.dir);
    const nodeModulesDir    = path.join(projectDir, 'node_modules');

    if (!fs.existsSync(nodeModulesDir)) {
      console.error(chalk.red(`Error: No node_modules at ${nodeModulesDir}`));
      process.exit(1);
    }

    let currentLock = readLockfile(projectDir);

    if (!currentLock) {
      console.error(chalk.red('Error: No warden.lock.json found. Run `warden scan` first.'));
      process.exit(1);
    }

    const watchTargets        = discoverScanTargets(projectDir);
    const typosquatOptions    = buildTyposquatOptions(readConfig(projectDir));

    console.log(chalk.bold('\nWarden watch — monitoring node_modules for changes...'));
    if (watchTargets.length > 1) {
      console.log(chalk.dim(`  Watching ${watchTargets.length} node_modules (root + ${watchTargets.length - 1} workspace package(s)).`));
    }
    console.log(chalk.dim('  Press Ctrl+C to stop.\n'));

    let debounce: ReturnType<typeof setTimeout> | null = null;

    const rescan = async () => {
      console.log(chalk.dim('\n[warden watch] Change detected — rescanning...'));
      try {
        const cache          = buildCacheFromLockfile(currentLock);
        const results        = await scanProject(projectDir, cache, undefined, true, undefined, typosquatOptions);
        const newPolicies    = buildPolicyMap(results);
        const newLock        = mergeLockfile(null, newPolicies);

        const summary = diffLockfiles(currentLock, newLock);
        printDiffSummary(summary, false);

        if (summary.packagesWithNewCapabilities > 0) {
          console.log(chalk.red.bold('[warden watch] WARNING: New capabilities detected. Run `warden approve` after reviewing.'));
        }

        currentLock = readLockfile(projectDir) ?? currentLock;
      } catch (err) {
        console.error(chalk.red(`[warden watch] Rescan error: ${(err as Error).message}`));
      }
    };

    for (const target of watchTargets) {
      fs.watch(target.nodeModulesDir, { recursive: true }, () => {
        if (debounce) clearTimeout(debounce);
        debounce = setTimeout(() => { void rescan(); }, 1000);
      });
    }
  });

// ─── config init ─────────────────────────────────────────────────────────────

const configCmd = program.command('config').description('Configuration management');

configCmd
  .command('init')
  .description('Interactively create a .wardenrc.json configuration file')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .action(async (opts: { dir: string }) => {
    const projectDir    = path.resolve(opts.dir);
    const configPath    = path.join(projectDir, '.wardenrc.json');

    if (fs.existsSync(configPath)) {
      console.log(chalk.yellow(`\n  .wardenrc.json already exists at ${configPath}`));
      console.log(chalk.dim('  Delete it first if you want to re-initialize.'));
      return;
    }

    const readline    = await import('node:readline');
    const rl          = readline.createInterface({ input: process.stdin, output: process.stdout });

    const ask = (q: string): Promise<string> =>
      new Promise(resolve => rl.question(q, answer => resolve(answer.trim())));

    console.log('');
    console.log(chalk.bold('Warden config init'));
    console.log(chalk.dim('  This will create a .wardenrc.json in your project directory.'));
    console.log('');

    const profileAnswer    = await ask('  Default profile [strict/default/lenient] (default: default): ');
    const profile          = ['strict', 'default', 'lenient'].includes(profileAnswer) ? profileAnswer : 'default';

    const autoApproveAnswer    = await ask('  Auto-approve new packages after warden install/update? [y/N]: ');
    const autoApprove          = autoApproveAnswer.toLowerCase() === 'y';

    const ignoreAnswer    = await ask('  Packages to ignore in warden verify (comma-separated, leave empty for none): ');
    const ignore          = ignoreAnswer ? ignoreAnswer.split(',').map(s => s.trim()).filter(Boolean) : [];

    const registriesAnswer    = await ask('  Private registry URLs trusted by warden integrity (comma-separated, leave empty for none): ');
    const registries          = registriesAnswer ? registriesAnswer.split(',').map(s => s.trim()).filter(Boolean) : [];

    rl.close();

    const config = {
      ...(profile !== 'default' ? { profile } : {}),
      ...(autoApprove ? { autoApprove } : {}),
      ...(ignore.length > 0 ? { ignore } : {}),
      ...(registries.length > 0 ? { registries } : {}),
    };

    fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n', 'utf8');

    console.log('');
    console.log(chalk.green(`  Created .wardenrc.json:`));
    console.log(chalk.dim('  ' + JSON.stringify(config, null, 2).replace(/\n/g, '\n  ')));
    console.log('');
  });

// ─── config recommend ─────────────────────────────────────────────────────────

configCmd
  .command('recommend')
  .description('Analyse the project and suggest a .wardenrc.json configuration')
  .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
  .option('--write', 'Write the recommended config to .wardenrc.json (will not overwrite an existing file)')
  .action((opts: { dir: string; write: boolean }) => {
    const projectDir     = path.resolve(opts.dir);
    const pkgJsonPath    = path.join(projectDir, 'package.json');

    if (!fs.existsSync(pkgJsonPath)) {
      console.error(chalk.red('Error: No package.json found. This command must be run in a Node.js project directory.'));
      process.exit(2);
    }

    const rec                                         = recommendConfig(projectDir);
    const { _projectType: projectType, ...config }    = rec;

    console.log('');
    console.log(chalk.bold('Warden config recommend'));
    console.log(chalk.dim(`  Detected project type: ${chalk.white(projectType)}`));
    console.log('');
    console.log(chalk.bold('  Recommended .wardenrc.json:'));
    console.log('');
    console.log('  ' + JSON.stringify(config, null, 2).replace(/\n/g, '\n  '));
    console.log('');

    const configPath = path.join(projectDir, '.wardenrc.json');

    if (opts.write) {
      if (fs.existsSync(configPath)) {
        console.log(chalk.yellow(`  .wardenrc.json already exists at ${configPath} — not overwriting.`));
        console.log(chalk.dim('  Delete it first if you want to apply the recommendation.'));
      } else {
        fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n', 'utf8');
        console.log(chalk.green(`  Written to ${configPath}`));
      }
    } else {
      console.log(chalk.dim('  Run with --write to apply this config, or edit it manually.'));
    }
  });

program.parse();
