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
import { LifecycleMode, LIFECYCLE_MODES, runLifecycleScriptsForProject } from '../lib/lifecycle';

export function registerInstallCommand(program: Command): void {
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
}
