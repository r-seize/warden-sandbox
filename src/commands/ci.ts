import * as path from 'node:path';
import * as fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { Command } from 'commander';
import chalk from 'chalk';
import { readLockfile, LOCKFILE_NAME } from '../policy/lockfile';
import { diffLockfiles, DiffSummary } from '../policy/policyDiff';
import { readConfig } from '../config';
import {
  CiIntegrityResult,
  CiVerifyResult,
  CiAuditResult,
  CI_HIGH_RISK_CAPS,
  CI_FAIL_ON_CHECKS,
  CiFailOnCheck,
  CI_AUDIT_LIST_BY_CHECK,
  readLockfileAtRef,
  collectBaselineViolations,
} from '../lib/ciHelpers';

export function registerCiCommand(program: Command): void {
  program
    .command('ci')
    .description('Run integrity, verify, and audit together as a single CI gate (one exit code)')
    .option('-d, --dir <path>', 'Project directory (default: cwd)', process.cwd())
    .option('--strict', 'Also fail on native addons and any declared life-cycle script (not just ones already flagged as risky)')
    .option(
      '--fail-on <check>',
      `Fail the gate on this check, from the committed lockfile: ${CI_FAIL_ON_CHECKS.join(', ')}. Repeatable. 'typosquat' is always enforced by \`warden verify\` regardless — listing it here is just explicit documentation of your policy.`,
      (value: string, previous: string[]) => previous.concat([value]),
      [] as string[],
    )
    .option('--baseline <ref>', 'Compare the current lockfile against the one committed at this git ref (tag/commit/branch); only NEW occurrences of a --fail-on check count')
    .option('--json', 'Output a single machine-readable JSON summary')
    .action((opts: { dir: string; strict: boolean; failOn: string[]; baseline?: string; json: boolean }) => {
      const projectDir    = path.resolve(opts.dir);
      const cliScript      = process.argv[1];
      const config         = readConfig(projectDir);

      const failOnInput = opts.failOn.length > 0 ? opts.failOn : (config.ci?.failOn ?? []);
      const invalidCheck = failOnInput.find(c => !CI_FAIL_ON_CHECKS.includes(c as CiFailOnCheck));
      if (invalidCheck) {
        console.error(chalk.red(`Error: Unknown --fail-on check "${invalidCheck}". Valid values: ${CI_FAIL_ON_CHECKS.join(', ')}`));
        process.exit(2);
      }
      const failOn = new Set(failOnInput as CiFailOnCheck[]);

      const baselineRef = opts.baseline ?? config.ci?.baseline;

      const runSubcommand = (name: string): { status: number; stdout: string; stderr: string } => {
        const result = spawnSync(process.execPath, [cliScript, name, '--dir', projectDir, '--json'], { encoding: 'utf8' });
        return { status: result.status ?? 2, stdout: result.stdout ?? '', stderr: result.stderr ?? '' };
      };

      // Skip the integrity gate entirely when there's no lockfile of any kind for
      // it to check (`warden integrity` itself understands npm, pnpm, and yarn).
      const hasAnyLockfile =
        fs.existsSync(path.join(projectDir, 'package-lock.json')) ||
        fs.existsSync(path.join(projectDir, 'node_modules', '.package-lock.json')) ||
        fs.existsSync(path.join(projectDir, 'pnpm-lock.yaml')) ||
        fs.existsSync(path.join(projectDir, 'yarn.lock'));

      let integrityStatus: 'ok' | 'failed' | 'skipped'    = 'skipped';
      let integrityResult: CiIntegrityResult | null       = null;
      let integrityError: string | null                   = null;

      if (hasAnyLockfile) {
        const { status, stdout, stderr } = runSubcommand('integrity');
        try {
          integrityResult    = JSON.parse(stdout) as CiIntegrityResult;
          integrityStatus    = status === 0 ? 'ok' : 'failed';
        } catch {
          integrityStatus    = 'failed';
          integrityError     = stderr.trim() || 'warden integrity did not produce valid output';
        }
      }

      const { stdout: verifyStdout, stderr: verifyStderr }    = runSubcommand('verify');
      let verifyResult: CiVerifyResult;
      let verifyError: string | null = null;
      try {
        verifyResult = JSON.parse(verifyStdout) as CiVerifyResult;
      } catch {
        verifyResult    = { ok: false, violations: [] };
        verifyError     = verifyStderr.trim() || 'warden verify did not produce valid output';
      }

      const { stdout: auditStdout }    = runSubcommand('audit');
      let auditResult: CiAuditResult | null = null;
      try {
        auditResult = JSON.parse(auditStdout) as CiAuditResult;
      } catch { /* audit is informational only — ignore parse failures */ }

      const highRiskCount = auditResult
        ? new Set(
            Object.entries(auditResult.byCapability)
              .filter(([cap]) => CI_HIGH_RISK_CAPS.has(cap))
              .flatMap(([, pkgs]) => pkgs),
          ).size
        : 0;

      const strictViolations: string[] = [];
      if (opts.strict && auditResult) {
        for (const key of auditResult.unsandboxedPackages) {
          strictViolations.push(`${key}: native addon (unsandboxed) — not allowed under --strict`);
        }
        for (const key of auditResult.lifecycleScriptPackages) {
          strictViolations.push(`${key}: declares an install-time life-cycle script — not allowed under --strict`);
        }
      }

      // --baseline: compare the committed lockfile against the one at a git ref.
      let baselineError: string | null       = null;
      let baselineSummary: DiffSummary | null = null;
      const baselineViolations: string[]      = [];

      if (baselineRef) {
        const baselineLock    = readLockfileAtRef(projectDir, baselineRef);
        const currentLock     = readLockfile(projectDir);
        if (!baselineLock || !currentLock) {
          baselineError = `Could not read ${LOCKFILE_NAME} at ref "${baselineRef}" (or the current one) — make sure it's committed there.`;
        } else {
          baselineSummary = diffLockfiles(baselineLock, currentLock);
          // Only gates the build when combined with --fail-on; used alone, --baseline is
          // purely informational (shows drift without failing anything).
          baselineViolations.push(...collectBaselineViolations(baselineSummary, failOn));
        }
      }

      // --fail-on: granular checks against the committed lockfile (same source `warden
      // audit` reports on). 'typosquat' is already unconditionally enforced by `verify`
      // itself (see policy/lockfile.ts), so listing it here never changes the outcome —
      // it's accepted anyway so a team's CI config can spell out its full policy explicitly.
      //
      // When --baseline is also given, this unconditional check is skipped — a baseline's
      // whole point is to grandfather in pre-existing issues and only gate on what's NEW,
      // which `baselineViolations` above already covers using the same --fail-on set.
      const failOnViolations: string[] = [];
      if (auditResult && !baselineRef) {
        for (const check of failOn) {
          if (check === 'new-capability') continue; // sourced from verify's own violations below
          const list = auditResult[CI_AUDIT_LIST_BY_CHECK[check]] as string[];
          for (const key of list) {
            failOnViolations.push(`${key}: ${check} — not allowed under --fail-on ${check}`);
          }
        }
        if (failOn.has('new-capability')) {
          for (const v of verifyResult.violations) {
            if (v.includes('new capabilities detected')) failOnViolations.push(v);
          }
        }
      }

      const ok = integrityStatus !== 'failed'
        && verifyResult.ok
        && strictViolations.length === 0
        && failOnViolations.length === 0
        && !baselineError
        && baselineViolations.length === 0;

      if (opts.json) {
        console.log(JSON.stringify({
          ok,
          integrity: integrityStatus === 'skipped' ? null : { ok: integrityStatus === 'ok', ...integrityResult, error: integrityError },
          verify: { ...verifyResult, error: verifyError },
          audit: auditResult ? { total: auditResult.total, highRisk: highRiskCount } : null,
          strict: opts.strict ? { ok: strictViolations.length === 0, violations: strictViolations } : null,
          failOn: failOn.size > 0 ? {
            checks: [...failOn],
            ok: failOnViolations.length === 0,
            violations: failOnViolations,
            appliedViaBaseline: Boolean(baselineRef),
          } : null,
          baseline: baselineRef ? {
            ref: baselineRef,
            ok: !baselineError && baselineViolations.length === 0,
            error: baselineError,
            violations: baselineViolations,
            summary: baselineSummary ? {
              newPackages: baselineSummary.newPackages,
              removedPackages: baselineSummary.removedPackages,
              packagesWithNewCapabilities: baselineSummary.packagesWithNewCapabilities,
              packagesWithNewRiskFlags: baselineSummary.packagesWithNewRiskFlags,
            } : null,
          } : null,
        }, null, 2));
        process.exit(ok ? 0 : 1);
      }

      console.log('');
      console.log(chalk.bold.underline('Warden CI'));
      console.log('');

      if (integrityStatus === 'skipped') {
        console.log(`  ${chalk.dim('~')} integrity   ${chalk.dim('skipped — no package-lock.json, pnpm-lock.yaml, or yarn.lock found')}`);
      } else if (integrityStatus === 'ok') {
        console.log(`  ${chalk.green('+')} integrity   ${chalk.green('ok')} ${chalk.dim(`(${integrityResult?.checked ?? 0} package(s) checked)`)}`);
      } else if (integrityError) {
        console.log(`  ${chalk.red('x')} integrity   ${chalk.red(integrityError)}`);
      } else {
        console.log(`  ${chalk.red('x')} integrity   ${chalk.red(`${integrityResult?.issues.length ?? 0} issue(s)`)}`);
        for (const issue of integrityResult?.issues ?? []) {
          console.log(`      ${chalk.red('-')} ${issue.package}: ${issue.issue}`);
        }
      }

      if (verifyError) {
        console.log(`  ${chalk.red('x')} verify      ${chalk.red(verifyError)}`);
      } else if (verifyResult.ok) {
        console.log(`  ${chalk.green('+')} verify      ${chalk.green('ok')}`);
      } else {
        console.log(`  ${chalk.red('x')} verify      ${chalk.red(`${verifyResult.violations.length} violation(s)`)}`);
        for (const v of verifyResult.violations) {
          console.log(`      ${chalk.red('-')} ${v}`);
        }
      }

      if (auditResult) {
        const riskLabel = highRiskCount > 0 ? chalk.yellow(`${highRiskCount} high-risk`) : chalk.green('0 high-risk');
        console.log(`  ${chalk.cyan('i')} audit       ${auditResult.total} package(s) scanned, ${riskLabel}`);
      }

      if (opts.strict) {
        if (strictViolations.length === 0) {
          console.log(`  ${chalk.green('+')} strict      ${chalk.green('ok')}`);
        } else {
          console.log(`  ${chalk.red('x')} strict      ${chalk.red(`${strictViolations.length} violation(s)`)}`);
          for (const v of strictViolations) {
            console.log(`      ${chalk.red('-')} ${v}`);
          }
        }
      }

      if (failOn.size > 0 && !baselineRef) {
        const label = `fail-on [${[...failOn].join(', ')}]`;
        if (failOnViolations.length === 0) {
          console.log(`  ${chalk.green('+')} ${label}  ${chalk.green('ok')}`);
        } else {
          console.log(`  ${chalk.red('x')} ${label}  ${chalk.red(`${failOnViolations.length} violation(s)`)}`);
          for (const v of failOnViolations) {
            console.log(`      ${chalk.red('-')} ${v}`);
          }
        }
      } else if (failOn.size > 0 && baselineRef) {
        console.log(chalk.dim(`  ~ fail-on [${[...failOn].join(', ')}]  applied against --baseline below (pre-existing issues are grandfathered in)`));
      }

      if (baselineRef) {
        if (baselineError) {
          console.log(`  ${chalk.red('x')} baseline    ${chalk.red(baselineError)}`);
        } else if (baselineViolations.length === 0) {
          console.log(`  ${chalk.green('+')} baseline    ${chalk.green('ok')} ${chalk.dim(`(vs ${baselineRef})`)}`);
          if (baselineSummary && (baselineSummary.newPackages > 0 || baselineSummary.packagesWithNewCapabilities > 0 || baselineSummary.packagesWithNewRiskFlags > 0)) {
            console.log(chalk.dim(`      ${baselineSummary.newPackages} new package(s), ${baselineSummary.packagesWithNewCapabilities} with new capabilities, ${baselineSummary.packagesWithNewRiskFlags} with new risk flags — none matched --fail-on`));
          }
        } else {
          console.log(`  ${chalk.red('x')} baseline    ${chalk.red(`${baselineViolations.length} violation(s) since ${baselineRef}`)}`);
          for (const v of baselineViolations) {
            console.log(`      ${chalk.red('-')} ${v}`);
          }
        }
      }

      console.log('');
      console.log(ok ? chalk.green.bold('  CI gate passed.') : chalk.red.bold('  CI gate failed.'));
      console.log('');

      process.exit(ok ? 0 : 1);
    });
}
