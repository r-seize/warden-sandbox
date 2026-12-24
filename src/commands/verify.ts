import * as path from 'node:path';
import * as fs from 'node:fs';
import { Command } from 'commander';
import chalk from 'chalk';
import { scanProject } from '../analyzer/packageScanner';
import { buildPolicyMap } from '../policy/policyGenerator';
import { readLockfile } from '../policy/lockfile';
import { printVerifyResult, printProgress, generateJUnitReport, generateSarifReport } from '../report/cliReport';
import { readConfig, isIgnored } from '../config';
import { buildCacheFromLockfile, buildTyposquatOptions } from '../lib/scanHelpers';

export function registerVerifyCommand(program: Command): void {
  program
    .command('verify')
    .description('Verify node_modules matches committed lockfile (exits non-zero if diverged)')
    .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
    .option('--json', 'Output machine-readable JSON (for CI pipelines)')
    .option('--sarif', 'Output SARIF 2.1.0 JSON (for GitHub Advanced Security / code scanning)')
    .option('--junit', 'Output JUnit XML (for Jenkins / GitLab CI test reporters)')
    .action(async (opts: { dir: string; json: boolean; sarif: boolean; junit: boolean }) => {
      const projectDir    = path.resolve(opts.dir);
      const existing      = readLockfile(projectDir);

      if (!existing) {
        console.error(chalk.red('Error: No warden.lock.json found.'));
        console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
        process.exit(2);
      }

      const nodeModulesDir = path.join(projectDir, 'node_modules');
      if (!fs.existsSync(nodeModulesDir)) {
        console.error(chalk.red(`Error: No node_modules at ${nodeModulesDir}`));
        console.error(chalk.dim('  Run `npm install` (or `pnpm install` / `yarn`) first.'));
        process.exit(2);
      }

      const config         = readConfig(projectDir);
      const cache          = buildCacheFromLockfile(existing);
      const machineOutput  = opts.json || opts.sarif || opts.junit;
      if (!machineOutput) console.log(chalk.bold('\nWarden verify — scanning node_modules...'));
      const results        = await scanProject(projectDir, cache, machineOutput ? undefined : (d, t, p) => printProgress(d, t, p), true, undefined, buildTyposquatOptions(config));
      const newPolicies    = buildPolicyMap(results);

      const ignoreList              = config.ignore ?? [];
      const violations: string[]    = [];

      for (const [key, newPolicy] of Object.entries(newPolicies)) {
        if (isIgnored(key, ignoreList)) continue;

        const lockedPolicy = existing.packages[key];

        if (!lockedPolicy) {
          violations.push(`${key}: not in lockfile (run 'warden scan' to register)`);
          continue;
        }

        // Checked independently of the content-hash branch below: a typosquat match is a
        // property of the package NAME, so it can newly apply to an already-approved,
        // content-unchanged entry (e.g. after upgrading warden to a version with a larger
        // typosquat list, or one that didn't have this detection at all).
        if (newPolicy.typosquatOf && newPolicy.typosquatOf !== lockedPolicy.typosquatOf) {
          violations.push(`${key}: package name is a likely typosquat of "${newPolicy.typosquatOf}" — re-review required`);
        }

        const newRiskyScripts = (newPolicy.lifecycleScriptRisks ?? []).filter(
          r => !(lockedPolicy.lifecycleScriptRisks ?? []).includes(r),
        );
        if (newRiskyScripts.length > 0) {
          violations.push(`${key}: life-cycle script matches risk pattern(s): ${newRiskyScripts.join('; ')} — re-review required`);
        }

        const newEvasionPatterns = (newPolicy.evasionPatterns ?? []).filter(
          p => !(lockedPolicy.evasionPatterns ?? []).includes(p),
        );
        if (newEvasionPatterns.length > 0) {
          violations.push(`${key}: code matches evasion pattern(s): ${newEvasionPatterns.join('; ')} — re-review required`);
        }

        if (lockedPolicy.contentHash !== newPolicy.contentHash) {
          violations.push(`${key}: content hash changed (package modified since last scan)`);
          continue;
        }

        const lockedCaps    = new Set(lockedPolicy.capabilities);
        const newCaps       = newPolicy.capabilities.filter(c => !lockedCaps.has(c));
        if (newCaps.length > 0) {
          violations.push(`${key}: new capabilities detected: ${newCaps.join(', ')}`);
        }

        if (lockedPolicy.status === 'pending-review') {
          violations.push(`${key}: status is 'pending-review' — explicit approval required`);
        }
      }

      // Packages removed from node_modules are not a violation — nothing to check for them.

      const ok = violations.length === 0;

      if (opts.sarif) {
        console.log(JSON.stringify(generateSarifReport(violations), null, 2));
        process.exit(ok ? 0 : 1);
      }

      if (opts.junit) {
        process.stdout.write(generateJUnitReport(violations));
        process.exit(ok ? 0 : 1);
      }

      if (opts.json) {
        console.log(JSON.stringify({ ok, violations }, null, 2));
      } else {
        console.log('');
        printVerifyResult(violations, ok);
      }
      process.exit(ok ? 0 : 1);
    });
}
