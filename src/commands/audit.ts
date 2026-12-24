import * as path from 'node:path';
import { Command } from 'commander';
import chalk from 'chalk';
import { readLockfile, writeLockfile } from '../policy/lockfile';
import { printAudit } from '../report/cliReport';

export function registerAuditCommand(program: Command): void {
  program
    .command('audit')
    .description('Show capability breakdown across all packages, grouped by risk level')
    .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
    .option('--json', 'Output raw JSON')
    .option('--fix', 'Auto-approve low-risk pending packages (only env-access and/or filesystem-read)')
    .action((opts: { dir: string; json: boolean; fix: boolean }) => {
      const projectDir    = path.resolve(opts.dir);
      const lockfile      = readLockfile(projectDir);

      if (!lockfile) {
        console.error(chalk.red('Error: No warden.lock.json found.'));
        console.error(chalk.dim('  Run `warden scan` first to generate the lockfile.'));
        process.exit(2);
      }

      if (opts.json) {
        const byCapability: Record<string, string[]> = {};
        const lifecycleScriptPackages: string[]       = [];
        const unsandboxedPackages: string[]           = [];
        const typosquatPackages: string[]             = [];
        const evasionPackages: string[]                = [];
        const unanalyzablePackages: string[]           = [];

        for (const [key, policy] of Object.entries(lockfile.packages)) {
          for (const cap of policy.capabilities) {
            if (!byCapability[cap]) byCapability[cap] = [];
            byCapability[cap].push(key);
          }
          if ((policy.lifecycleScripts?.length ?? 0) > 0) lifecycleScriptPackages.push(key);
          if (policy.status === 'unsandboxed') unsandboxedPackages.push(key);
          if (policy.typosquatOf) typosquatPackages.push(key);
          if ((policy.evasionPatterns?.length ?? 0) > 0) evasionPackages.push(key);
          if (policy.unanalyzable) unanalyzablePackages.push(key);
        }

        console.log(JSON.stringify({
          total: Object.keys(lockfile.packages).length,
          byCapability,
          lifecycleScriptPackages,
          unsandboxedPackages,
          typosquatPackages,
          evasionPackages,
          unanalyzablePackages,
        }, null, 2));
      } else {
        printAudit(lockfile);
      }

      if (opts.fix) {
        const LOW_RISK_ONLY = new Set(['env-access', 'filesystem-read']);
        const toFix = Object.entries(lockfile.packages).filter(([, p]) => {
          if (p.status !== 'pending-review') return false;
          // A typosquat match or a risky life-cycle script is never "low-risk" regardless
          // of declared capabilities — a zero-capability package otherwise passes
          // `[].every(...)` vacuously.
          if (p.typosquatOf) return false;
          if ((p.lifecycleScriptRisks ?? []).length > 0) return false;
          if ((p.evasionPatterns ?? []).length > 0) return false;
          return p.capabilities.every(c => LOW_RISK_ONLY.has(c));
        });

        if (toFix.length === 0) {
          console.log(chalk.dim('\n  --fix: No low-risk pending packages to auto-approve.'));
          return;
        }

        for (const [, entry] of toFix) {
          entry.status = 'approved';
          delete entry.note;
        }

        lockfile.generatedAt = new Date().toISOString();
        writeLockfile(projectDir, lockfile);
        console.log(chalk.green(`\n  --fix: Auto-approved ${toFix.length} low-risk package(s).`));
      }
    });
}
