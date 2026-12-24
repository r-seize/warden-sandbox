import * as path from 'node:path';
import * as fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { Command } from 'commander';
import chalk from 'chalk';
import { readLockfile } from '../policy/lockfile';
import { readConfig } from '../config';
import { executeUnderWarden } from '../lib/execContext';

export function registerRunCommand(program: Command): void {
  program
    .command('run <script>')
    .description('Execute a script with Warden observation (or enforcement with --enforce)')
    .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
    .option('--enforce', 'Block capability violations instead of just logging them')
    .option('--watch', 'Re-run the script whenever it changes (spawns a fresh child process each time)')
    .option(
      '--profile <profile>',
      'Policy profile: strict (additionally blocks env-access), lenient (allows filesystem-read + env-access without approval)',
    )
    .option('--timeout <ms>', 'Kill the script if it runs longer than this many milliseconds')
    .option('--json', 'Emit violations as ndjson to stderr instead of human-readable messages')
    .option(
      '--on-violation <action>',
      'What to do on a violation: log (default), block (exit 1), or prompt (interactive)',
      'log',
    )
    .option('--stack', 'Attach a full stack trace to every violation event')
    .action(async (scriptArg: string, opts: { dir: string; enforce: boolean; watch: boolean; profile?: string; timeout?: string; json: boolean; onViolation: string; stack: boolean }) => {
      const projectDir    = path.resolve(opts.dir);
      const config        = readConfig(projectDir);
      const profile       = (opts.profile ?? config.profile ?? 'default') as import('../runtime/moduleLoaderHook').Profile;
      const timeoutMs     = opts.timeout ? parseInt(opts.timeout, 10) : 0;
      const scriptPath    = path.resolve(scriptArg);

      if (!fs.existsSync(scriptPath)) {
        console.error(chalk.red(`Error: Script not found: ${scriptPath}`));
        console.error(chalk.dim(`  Checked: ${scriptPath}`));
        process.exit(2);
      }

      const validOnViolation = ['log', 'block', 'prompt'];
      if (!validOnViolation.includes(opts.onViolation)) {
        console.error(chalk.red(`Error: Invalid --on-violation value "${opts.onViolation}". Valid values: ${validOnViolation.join(', ')}`));
        process.exit(2);
      }

      const validProfiles = ['strict', 'default', 'lenient'];
      if (!validProfiles.includes(profile)) {
        console.error(chalk.red(`Error: Invalid profile "${profile}". Valid values: ${validProfiles.join(', ')}`));
        process.exit(2);
      }

      // --watch: delegate to child processes so hooks can be re-installed each run
      if (opts.watch) {
        const runArgs = [process.argv[1], 'run', scriptArg, '--dir', projectDir];
        if (opts.enforce) runArgs.push('--enforce');
        if (profile !== 'default') runArgs.push('--profile', profile);
        if (timeoutMs > 0) runArgs.push('--timeout', String(timeoutMs));

        const doRun = () => {
          process.stdout.write(chalk.dim(`\n[Warden] > Running ${scriptArg}\n`));
          spawnSync(process.execPath, runArgs, { stdio: 'inherit', timeout: timeoutMs || undefined });
        };

        doRun();
        process.stdout.write(chalk.dim(`\n[Warden] Watching ${scriptArg} for changes… (Ctrl+C to stop)\n`));

        let debounce: ReturnType<typeof setTimeout> | null = null;
        fs.watch(scriptPath, () => {
          if (debounce) clearTimeout(debounce);
          debounce = setTimeout(doRun, 150);
        });
        return; // keep process alive via fs.watch
      }

      const lockfile = readLockfile(projectDir);
      if (!lockfile) {
        console.error(chalk.red('Error: No warden.lock.json found.'));
        console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
        process.exit(2);
      }

      const result = await executeUnderWarden(scriptPath, {
        lockfile,
        enforce: opts.enforce,
        profile,
        timeoutMs,
        json: opts.json,
        onViolationAction: opts.onViolation as 'log' | 'block' | 'prompt',
        stack: opts.stack,
        label: `Running ${scriptArg}`,
      });
      process.exitCode = result.exitCode;
    });
}
