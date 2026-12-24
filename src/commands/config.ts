import * as path from 'node:path';
import * as fs from 'node:fs';
import { Command } from 'commander';
import chalk from 'chalk';
import { recommendConfig } from '../policy/policyGenerator';

export function registerConfigCommand(program: Command): void {
  const configCmd = program.command('config').description('Configuration management');

  configCmd
    .command('init')
    .description('Interactively create a .wardenrc.json configuration file')
    .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
    .action(async (opts: { dir: string }) => {
      const projectDir    = path.resolve(opts.dir);
      const configPath    = path.join(projectDir, '.wardenrc.json');

      if (fs.existsSync(configPath)) {
        console.log(chalk.yellow(`\n  .wardenrc.json already exists at ${configPath}`));
        console.log(chalk.dim('  Delete it first if you want to re-initialize.'));
        return;
      }

      const readline    = await import('node:readline');
      const rl          = readline.createInterface({ input: process.stdin, output: process.stdout });

      const ask = (q: string): Promise<string> =>
        new Promise(resolve => rl.question(q, answer => resolve(answer.trim())));

      console.log('');
      console.log(chalk.bold('Warden config init'));
      console.log(chalk.dim('  This will create a .wardenrc.json in your project directory.'));
      console.log('');

      const profileAnswer    = await ask('  Default profile [strict/default/lenient] (default: default): ');
      const profile          = ['strict', 'default', 'lenient'].includes(profileAnswer) ? profileAnswer : 'default';

      const autoApproveAnswer    = await ask('  Auto-approve new packages after warden install/update? [y/N]: ');
      const autoApprove          = autoApproveAnswer.toLowerCase() === 'y';

      const ignoreAnswer    = await ask('  Packages to ignore in warden verify (comma-separated, leave empty for none): ');
      const ignore          = ignoreAnswer ? ignoreAnswer.split(',').map(s => s.trim()).filter(Boolean) : [];

      const registriesAnswer    = await ask('  Private registry URLs trusted by warden integrity (comma-separated, leave empty for none): ');
      const registries          = registriesAnswer ? registriesAnswer.split(',').map(s => s.trim()).filter(Boolean) : [];

      rl.close();

      const config = {
        ...(profile !== 'default' ? { profile } : {}),
        ...(autoApprove ? { autoApprove } : {}),
        ...(ignore.length > 0 ? { ignore } : {}),
        ...(registries.length > 0 ? { registries } : {}),
      };

      fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n', 'utf8');

      console.log('');
      console.log(chalk.green(`  Created .wardenrc.json:`));
      console.log(chalk.dim('  ' + JSON.stringify(config, null, 2).replace(/\n/g, '\n  ')));
      console.log('');
    });

  configCmd
    .command('recommend')
    .description('Analyse the project and suggest a .wardenrc.json configuration')
    .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
    .option('--write', 'Write the recommended config to .wardenrc.json (will not overwrite an existing file)')
    .action((opts: { dir: string; write: boolean }) => {
      const projectDir     = path.resolve(opts.dir);
      const pkgJsonPath    = path.join(projectDir, 'package.json');

      if (!fs.existsSync(pkgJsonPath)) {
        console.error(chalk.red('Error: No package.json found. This command must be run in a Node.js project directory.'));
        process.exit(2);
      }

      const rec                                         = recommendConfig(projectDir);
      const { _projectType: projectType, ...config }    = rec;

      console.log('');
      console.log(chalk.bold('Warden config recommend'));
      console.log(chalk.dim(`  Detected project type: ${chalk.white(projectType)}`));
      console.log('');
      console.log(chalk.bold('  Recommended .wardenrc.json:'));
      console.log('');
      console.log('  ' + JSON.stringify(config, null, 2).replace(/\n/g, '\n  '));
      console.log('');

      const configPath = path.join(projectDir, '.wardenrc.json');

      if (opts.write) {
        if (fs.existsSync(configPath)) {
          console.log(chalk.yellow(`  .wardenrc.json already exists at ${configPath} — not overwriting.`));
          console.log(chalk.dim('  Delete it first if you want to apply the recommendation.'));
        } else {
          fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n', 'utf8');
          console.log(chalk.green(`  Written to ${configPath}`));
        }
      } else {
        console.log(chalk.dim('  Run with --write to apply this config, or edit it manually.'));
      }
    });
}
