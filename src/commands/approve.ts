import * as path from 'node:path';
import * as fs from 'node:fs';
import { Command } from 'commander';
import chalk from 'chalk';
import { readLockfile, writeLockfile, LOCKFILE_NAME } from '../policy/lockfile';
import { readConfig } from '../config';
import { parseApproveChoice, applyApproveChoice } from '../policy/approveChoice';
import { explainPackage } from '../analyzer/explainer';
import { buildCacheFromLockfile, buildTyposquatOptions } from '../lib/scanHelpers';

export function registerApproveCommand(program: Command): void {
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
          const { scanProject: rescanProject }    = await import('../analyzer/packageScanner') as typeof import('../analyzer/packageScanner');
          const { buildPolicyMap }                = await import('../policy/policyGenerator') as typeof import('../policy/policyGenerator');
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
          existing.add(opts.capability as import('../analyzer/capabilityMap').Capability);
          entry.allowedCapabilities = [...existing];
        } else {
          // Full approval: clear any previous per-capability restriction.
          delete entry.allowedCapabilities;
        }

        if (opts.deny) {
          const existingDenied = new Set(entry.deniedCapabilities ?? []);
          existingDenied.add(opts.deny as import('../analyzer/capabilityMap').Capability);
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
}
