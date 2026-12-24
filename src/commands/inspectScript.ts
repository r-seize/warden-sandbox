import * as path from 'node:path';
import * as fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { Command } from 'commander';
import chalk from 'chalk';
import { readLockfile, writeLockfile } from '../policy/lockfile';
import { readConfig } from '../config';
import { analyzeLifecycleScriptRisk } from '../analyzer/scriptRisk';
import { executeUnderWarden } from '../lib/execContext';
import {
  LIFECYCLE_SCRIPT_NAMES,
  NODE_FILE_SCRIPT_RE,
  LifecycleMode,
  LIFECYCLE_MODES,
  runLifecycleScript,
  promptLifecycleDecision,
} from '../lib/lifecycle';

export function registerInspectScriptCommand(program: Command): void {
  program
    .command('inspect-script <pkg> [script]')
    .description("Review (and sandbox-run when possible) a package's npm life-cycle script before approving it")
    .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
    .option('--enforce', 'Block capability violations instead of just logging them')
    .option('--profile <profile>', 'Policy profile: strict, default, or lenient')
    .option('--timeout <ms>', 'Kill the script if it runs longer than this many milliseconds')
    .option(
      '--lifecycle <mode>',
      `Apply a full life-cycle policy instead of just --enforce: ${LIFECYCLE_MODES.join(', ')}. ` +
      "'block' refuses to run without prior approval and offers an allow-once/allow-always/skip decision, " +
      'same as `warden install --lifecycle`.',
    )
    .action(async (
      pkgArg: string,
      scriptArg: string | undefined,
      opts: { dir: string; enforce: boolean; profile?: string; timeout?: string; lifecycle?: string },
    ) => {
      const projectDir        = path.resolve(opts.dir);
      const nodeModulesDir    = path.join(projectDir, 'node_modules');

      if (!fs.existsSync(nodeModulesDir)) {
        console.error(chalk.red(`Error: No node_modules at ${nodeModulesDir}`));
        console.error(chalk.dim('  Run `npm install` (or `pnpm install` / `yarn`) first.'));
        process.exit(2);
      }

      const pkgDir = pkgArg.startsWith('@')
        ? path.join(nodeModulesDir, ...pkgArg.split('/'))
        : path.join(nodeModulesDir, pkgArg);

      let pkgJson: { name?: string; version?: string; scripts?: Record<string, string> };
      try {
        pkgJson = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'));
      } catch {
        console.error(chalk.red(`Error: Could not read package.json for "${pkgArg}" under ${nodeModulesDir}.`));
        process.exit(2);
      }

      const scripts = pkgJson.scripts ?? {};

      let targets: string[];
      if (scriptArg) {
        if (!LIFECYCLE_SCRIPT_NAMES.includes(scriptArg)) {
          console.error(chalk.red(`Error: "${scriptArg}" is not a life-cycle script. Valid values: ${LIFECYCLE_SCRIPT_NAMES.join(', ')}`));
          process.exit(2);
        }
        if (!scripts[scriptArg]) {
          console.error(chalk.red(`Error: ${pkgArg} does not declare a "${scriptArg}" script.`));
          process.exit(2);
        }
        targets = [scriptArg];
      } else {
        targets = LIFECYCLE_SCRIPT_NAMES.filter(s => !!scripts[s]);
        if (targets.length === 0) {
          console.log(chalk.green(`\n  ${pkgArg} declares no life-cycle scripts (preinstall/install/postinstall) — nothing to inspect.`));
          return;
        }
      }

      const lockfile = readLockfile(projectDir);
      if (!lockfile) {
        console.error(chalk.red('Error: No warden.lock.json found.'));
        console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
        process.exit(2);
      }

      const config       = readConfig(projectDir);
      const profile      = (opts.profile ?? config.profile ?? 'default') as import('../runtime/moduleLoaderHook').Profile;
      const timeoutMs    = opts.timeout ? parseInt(opts.timeout, 10) : 0;

      const lifecycleMode = opts.lifecycle as LifecycleMode | undefined;
      if (lifecycleMode && !LIFECYCLE_MODES.includes(lifecycleMode)) {
        console.error(chalk.red(`Error: Invalid --lifecycle value "${lifecycleMode}". Valid values: ${LIFECYCLE_MODES.join(', ')}`));
        process.exit(2);
      }

      let anyFailed = false;
      const pkgKey = Object.keys(lockfile.packages).find(k => k.slice(0, k.lastIndexOf('@')) === pkgArg);

      for (const scriptName of targets) {
        const command = scripts[scriptName];
        console.log('');
        console.log(chalk.bold.underline(`Warden Inspect: ${pkgArg} — ${scriptName}`));
        console.log(chalk.dim(`  Command: ${command}`));

        if (lifecycleMode) {
          const entry       = pkgKey ? lockfile.packages[pkgKey] : undefined;
          let outcome         = await runLifecycleScript(
            command, pkgDir, lifecycleMode, entry?.lifecycleApproved ?? false, lockfile, timeoutMs,
            `Inspecting (${lifecycleMode}): ${pkgArg} ${scriptName}`,
          );

          if (outcome.requiresDecision) {
            const decision = await promptLifecycleDecision(pkgArg, scriptName, command, outcome);
            if (decision === 'skip') {
              console.log(chalk.yellow(`  Skipped — no decision to run it.`));
              continue;
            }
            if (decision === 'allow-always' && entry) entry.lifecycleApproved = true;
            if (outcome.sandboxable && !outcome.entryNotFound) {
              outcome = await runLifecycleScript(
                command, pkgDir, 'sandbox', true, lockfile, timeoutMs,
                `Inspecting (${lifecycleMode}): ${pkgArg} ${scriptName}`,
              );
            } else if (!outcome.entryNotFound) {
              console.log(chalk.dim(`  Running un-sandboxable command directly, with no protection: ${command}`));
              spawnSync(command, { cwd: pkgDir, stdio: 'inherit', shell: true, timeout: timeoutMs || undefined });
            }
            if (entry && decision === 'allow-always') writeLockfile(projectDir, lockfile);
          }

          if (outcome.violations.length > 0) {
            console.log(chalk.red.bold(`  Observed capability(ies): ${outcome.violations.join(', ')}`));
            anyFailed = true;
          } else if (outcome.ran) {
            console.log(chalk.green('  No capability violations observed.'));
          }
          continue;
        }

        const match = NODE_FILE_SCRIPT_RE.exec(command);
        if (!match) {
          console.log(chalk.yellow('  Cannot be sandboxed automatically — not a direct `node <file>.js` invocation.'));
          const risks = analyzeLifecycleScriptRisk(command);
          if (risks.length > 0) {
            console.log(chalk.red.bold('  Risk patterns found in this command:'));
            for (const risk of risks) console.log(`    ${chalk.red('-')} ${risk}`);
          } else {
            console.log(chalk.dim('  No known risk patterns matched — this is not a guarantee the command is safe.'));
          }
          console.log(chalk.dim('  Review the command above manually before approving this package.'));
          continue;
        }

        const entryFile = path.resolve(pkgDir, match[2]);
        if (!fs.existsSync(entryFile)) {
          console.log(chalk.yellow(`  Cannot be sandboxed — resolved entry file not found: ${entryFile}`));
          continue;
        }

        const result = await executeUnderWarden(entryFile, {
          lockfile,
          enforce: opts.enforce,
          profile,
          timeoutMs,
          json: false,
          onViolationAction: 'log',
          stack: false,
          label: `Inspecting ${pkgArg} — ${scriptName} (${command})`,
        });
        if (result.exitCode !== 0) anyFailed = true;
      }

      console.log('');
      process.exit(anyFailed ? 1 : 0);
    });
}
