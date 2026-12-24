import * as path from 'node:path';
import * as fs from 'node:fs';
import { Command } from 'commander';
import chalk from 'chalk';
import { readLockfile } from '../policy/lockfile';
import { printDepGraph } from '../report/cliReport';
import { buildDepGraph } from '../analyzer/depGraph';

export function registerGraphCommand(program: Command): void {
  program
    .command('graph [pkg]')
    .description('Show the dependency tree with capability annotations')
    .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
    .option('--depth <n>', 'Maximum depth to display (default: 3)', '3')
    .option('--json', 'Output raw JSON')
    .action((pkgArg: string | undefined, opts: { dir: string; depth: string; json: boolean }) => {
      const projectDir        = path.resolve(opts.dir);
      const nodeModulesDir    = path.join(projectDir, 'node_modules');
      const lockfile          = readLockfile(projectDir);

      if (!lockfile) {
        console.error(chalk.red('Error: No warden.lock.json found.'));
        console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
        process.exit(2);
      }

      if (!fs.existsSync(nodeModulesDir)) {
        console.error(chalk.red(`Error: No node_modules at ${nodeModulesDir}`));
        console.error(chalk.dim('  Run `npm install` (or `pnpm install` / `yarn`) first.'));
        process.exit(2);
      }

      const graph       = buildDepGraph(nodeModulesDir, lockfile);
      const maxDepth    = parseInt(opts.depth, 10) || 3;

      if (opts.json) {
        const obj: Record<string, unknown> = {};
        for (const [key, node] of graph) {
          obj[key] = { capabilities: node.capabilities, deps: node.deps };
        }
        console.log(JSON.stringify(obj, null, 2));
        return;
      }

      let rootKeys: string[] = [];
      if (pkgArg) {
        rootKeys = Array.from(graph.keys()).filter(k => {
          const i = k.lastIndexOf('@');
          return k.slice(0, i) === pkgArg || k === pkgArg;
        });
        if (rootKeys.length === 0) {
          console.error(chalk.red(`Error: Package "${pkgArg}" not found in lockfile.`));
          process.exit(1);
        }
      }

      printDepGraph(graph, rootKeys, maxDepth);
    });
}
