import * as path from 'node:path';
import * as fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { Command } from 'commander';
import chalk from 'chalk';
import { scanProject } from '../analyzer/packageScanner';
import { buildPolicyMap } from '../policy/policyGenerator';
import { readLockfile, writeLockfile, mergeLockfile } from '../policy/lockfile';
import { printProgress } from '../report/cliReport';
import { readConfig } from '../config';
import { buildCacheFromLockfile, buildTyposquatOptions, detectPackageManager } from '../lib/scanHelpers';

export function registerUpdateCommand(program: Command): void {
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
}
