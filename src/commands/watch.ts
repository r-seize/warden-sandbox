import * as path from 'node:path';
import * as fs from 'node:fs';
import { Command } from 'commander';
import chalk from 'chalk';
import { scanProject, discoverScanTargets } from '../analyzer/packageScanner';
import { buildPolicyMap } from '../policy/policyGenerator';
import { readLockfile, mergeLockfile } from '../policy/lockfile';
import { diffLockfiles } from '../policy/policyDiff';
import { printDiffSummary } from '../report/cliReport';
import { readConfig } from '../config';
import { buildCacheFromLockfile, buildTyposquatOptions } from '../lib/scanHelpers';

export function registerWatchCommand(program: Command): void {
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
}
