import * as path from 'node:path';
import * as fs from 'node:fs';
import { Command } from 'commander';
import chalk from 'chalk';
import { explainPackage } from '../analyzer/explainer';
import { printExplain } from '../report/cliReport';

export function registerExplainCommand(program: Command): void {
  program
    .command('explain <pkg>')
    .description('Show which files and lines triggered each capability for a package')
    .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
    .option('--json', 'Output raw JSON')
    .action((pkgArg: string, opts: { dir: string; json: boolean }) => {
      const projectDir        = path.resolve(opts.dir);
      const nodeModulesDir    = path.join(projectDir, 'node_modules');

      if (!fs.existsSync(nodeModulesDir)) {
        console.error(chalk.red(`Error: No node_modules at ${nodeModulesDir}`));
        console.error(chalk.dim('  Run `npm install` (or `pnpm install` / `yarn`) first.'));
        process.exit(2);
      }

      const result = explainPackage(nodeModulesDir, pkgArg);

      if (opts.json) {
        console.log(JSON.stringify(result, null, 2));
        return;
      }

      printExplain(result);
    });
}
