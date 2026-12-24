import * as path from 'node:path';
import { Command } from 'commander';
import chalk from 'chalk';
import { readConfig } from '../config';
import { DEFAULT_TRUSTED_REGISTRIES, IntegrityIssue, findIntegrityLockfile, readIntegrityEntries } from '../lib/integrityHelpers';
import { LockfileIntegrityEntry } from '../analyzer/lockfileParsers';

export function registerIntegrityCommand(program: Command): void {
  program
    .command('integrity')
    .description('Check that all packages were installed from a trusted registry and have integrity hashes')
    .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
    .option('--lockfile <kind>', 'Which lockfile to check: auto (default), npm, pnpm, or yarn', 'auto')
    .option('--json', 'Output raw JSON')
    .action((opts: { dir: string; lockfile: string; json: boolean }) => {
      const projectDir = path.resolve(opts.dir);
      const config               = readConfig(projectDir);
      const trustedRegistries    = [...DEFAULT_TRUSTED_REGISTRIES, ...(config.registries ?? [])];
      const privateScopes        = config.privateScopes ?? [];

      const validLockfileKinds = ['auto', 'npm', 'pnpm', 'yarn'];
      if (!validLockfileKinds.includes(opts.lockfile)) {
        console.error(chalk.red(`Error: Invalid --lockfile value "${opts.lockfile}". Valid values: ${validLockfileKinds.join(', ')}`));
        process.exit(2);
      }

      const lockfile = findIntegrityLockfile(projectDir, opts.lockfile === 'auto' ? undefined : opts.lockfile);
      if (!lockfile) {
        console.error(chalk.red('Error: No package-lock.json, pnpm-lock.yaml, or yarn.lock found.'));
        console.error(chalk.dim('  Run `npm install` / `pnpm install` / `yarn install` first.'));
        process.exit(2);
      }

      let entries: LockfileIntegrityEntry[];
      try {
        entries = readIntegrityEntries(lockfile);
      } catch (err) {
        console.error(chalk.red(`Error: Could not parse ${path.basename(lockfile.path)}.`));
        console.error(chalk.dim(`  ${(err as Error).message}`));
        process.exit(2);
      }

      const issues: IntegrityIssue[]    = [];
      const checked: string[]           = [];

      for (const entry of entries) {
        const displayName = entry.version ? `${entry.name}@${entry.version}` : entry.name;
        checked.push(displayName);

        if (!entry.integrity) {
          issues.push({ package: displayName, issue: 'missing integrity hash — package may have been installed from a local path or git ref' });
          continue;
        }

        if (lockfile.kind !== 'pnpm' && entry.resolved && !trustedRegistries.some(registry => entry.resolved!.startsWith(registry))) {
          // pnpm-lock.yaml generally omits the registry URL for ordinary registry
          // packages (only tarball/git/local sources record one) — only npm/yarn
          // lockfiles always record it, so only those are checked against the allowlist.
          issues.push({ package: displayName, issue: `non-registry source: ${entry.resolved}` });
        }

        const matchedScope = privateScopes.find(scope => entry.name.startsWith(scope + '/') || entry.name === scope);
        if (matchedScope && entry.resolved && trustedRegistries.some(r => r.includes('registry.npmjs.org') && entry.resolved!.startsWith(r))) {
          issues.push({ package: displayName, issue: `scope confusion: "${matchedScope}" is configured as a private scope but resolved from the public npm registry` });
        }
      }

      if (opts.json) {
        console.log(JSON.stringify({ checked: checked.length, lockfile: lockfile.kind, issues }, null, 2));
        process.exit(issues.length > 0 ? 1 : 0);
      }

      console.log('');
      console.log(chalk.bold.underline('Warden Integrity Check'));
      console.log(`  Checked ${checked.length} packages from ${path.basename(lockfile.path)}`);
      console.log('');

      if (issues.length === 0) {
        console.log(chalk.green('  All packages installed from registry with valid integrity hashes.'));
      } else {
        console.log(chalk.red.bold(`  ${issues.length} package(s) with integrity concerns:`));
        console.log('');
        for (const issue of issues) {
          console.log(`  ${chalk.red('-')} ${chalk.bold(issue.package)}`);
          console.log(`    ${chalk.dim(issue.issue)}`);
        }
      }
      console.log('');

      process.exit(issues.length > 0 ? 1 : 0);
    });
}
