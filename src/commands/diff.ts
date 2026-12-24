import * as path from 'node:path';
import * as fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { Command } from 'commander';
import chalk from 'chalk';
import { scanProject } from '../analyzer/packageScanner';
import { buildPolicyMap } from '../policy/policyGenerator';
import { readLockfile, mergeLockfile, LockfileData } from '../policy/lockfile';
import { diffLockfiles } from '../policy/policyDiff';
import { printDiffSummary, printProgress } from '../report/cliReport';
import { readConfig } from '../config';
import { buildCacheFromLockfile, buildTyposquatOptions } from '../lib/scanHelpers';

export function registerDiffCommand(program: Command): void {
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
}
