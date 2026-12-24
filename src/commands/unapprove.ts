import * as path from 'node:path';
import { Command } from 'commander';
import chalk from 'chalk';
import { readLockfile, writeLockfile, LOCKFILE_NAME } from '../policy/lockfile';

export function registerUnapproveCommand(program: Command): void {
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
}
