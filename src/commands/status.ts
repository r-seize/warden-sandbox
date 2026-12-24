import * as path from 'node:path';
import { Command } from 'commander';
import chalk from 'chalk';
import { readLockfile } from '../policy/lockfile';
import { printStatus } from '../report/cliReport';

export function registerStatusCommand(program: Command): void {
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
}
