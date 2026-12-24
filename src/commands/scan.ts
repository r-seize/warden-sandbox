import * as path from 'node:path';
import * as fs from 'node:fs';
import { Command } from 'commander';
import chalk from 'chalk';
import { scanProject } from '../analyzer/packageScanner';
import { buildPolicyMap } from '../policy/policyGenerator';
import { readLockfile, writeLockfile, mergeLockfile, LOCKFILE_NAME } from '../policy/lockfile';
import { printScanSummary, printLockfileOverview, createProgressPrinter } from '../report/cliReport';
import { readConfig } from '../config';
import { buildCacheFromLockfile, buildTyposquatOptions } from '../lib/scanHelpers';

export function registerScanCommand(program: Command): void {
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
}
