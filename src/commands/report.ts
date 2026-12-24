import * as path from 'node:path';
import * as fs from 'node:fs';
import { Command } from 'commander';
import chalk from 'chalk';
import { readLockfile } from '../policy/lockfile';
import { generateMarkdownReport } from '../report/cliReport';

export function registerReportCommand(program: Command): void {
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
}
