import * as path from 'node:path';
import { spawnSync } from 'node:child_process';
import { Command } from 'commander';
import chalk from 'chalk';
import { readLockfile, writeLockfile, LOCKFILE_NAME } from '../policy/lockfile';
import { formatCapability } from '../report/cliReport';
import { ProbeOutcome, probeOnePackage, applyProbeOutcome } from '../lib/probeHelpers';

export function registerProbeCommand(program: Command): void {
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
}
