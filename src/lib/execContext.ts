import * as path from 'node:path';
import * as fs from 'node:fs';
import chalk from 'chalk';
import { LockfileData } from '../policy/lockfile';

export interface WardenExecOptions {
  lockfile: LockfileData;
  enforce: boolean;
  profile: import('../runtime/moduleLoaderHook').Profile;
  timeoutMs: number;
  json: boolean;
  onViolationAction: 'log' | 'block' | 'prompt';
  stack: boolean;
  /** Printed above the mode banner, e.g. "Running script.js". */
  label: string;
  /** Suppress the label/mode banner and the violation summary — for callers
   *  (like `warden probe --json`) that need clean stdout to print their own JSON. */
  quiet?: boolean;
}

export interface ExecuteUnderWardenResult {
  exitCode: number;
  violations: Array<{ pkg: string; cap: string; api: string; stack?: string }>;
}

/**
 * Install Warden's CJS/ESM module hooks, run `scriptPath` under them, print a
 * violation summary, and return an exit code. Shared by `warden run`,
 * `warden inspect-script`, `warden install --lifecycle`, and `warden probe` —
 * all ultimately just need "execute this one Node.js entry file under the
 * lockfile's policy" with the same reporting.
 */
export async function executeUnderWarden(scriptPath: string, opts: WardenExecOptions): Promise<ExecuteUnderWardenResult> {
  // Capture native import() before SES's lockdown() can patch Function.
  // new Function prevents tsc (module: CommonJS) from rewriting import() → require().
  // Must be created before any require('../runtime/...') calls since loading
  // moduleLoaderHook triggers ses/lockdown when --enforce is active.
  const { pathToFileURL }    = require('node:url') as typeof import('node:url');
  const nativeImport         = new Function('url', 'return import(url)') as (url: string) => Promise<unknown>;

  // Lazy imports: avoid loading ses before this command is chosen
  // (lockdown() must only be called here, not at module-load time)
  const { installModuleLoaderHook }    = require('../runtime/moduleLoaderHook') as typeof import('../runtime/moduleLoaderHook');
  const { installEsmLoaderHook }       = require('../runtime/esmLoaderHook') as typeof import('../runtime/esmLoaderHook');
  const { createViolationHandler }     = require('../runtime/violationHandler') as typeof import('../runtime/violationHandler');

  const violationLog: Array<{ pkg: string; cap: string; api: string; stack?: string }> = [];

  // --on-violation block maps to 'exit' mode; 'log' and 'prompt' both log for now.
  // 'prompt' is interactive and only meaningful outside --enforce.
  const resolvedMode = opts.enforce
    ? 'throw'
    : opts.onViolationAction === 'block'
    ? 'exit'
    : 'log';

  const onViolation = createViolationHandler({
    mode: resolvedMode,
    jsonLogging: opts.json,
    captureStack: opts.stack,
    onViolation: (event) => {
      violationLog.push({ pkg: event.packageName, cap: event.capability, api: event.apiAccessed, stack: event.stack });
    },
  });

  // ESM violations arrive via MessagePort from the loader thread — calling them
  // from an event listener in enforce (throw) mode would produce an uncaught
  // event-loop exception (caught by SES before our try/catch).
  // ESM enforcement is handled by the loader thread returning stub modules;
  // we only need to log violations in the main thread.
  const esmOnViolation = createViolationHandler({
    mode: 'log',
    jsonLogging: opts.json,
    captureStack: opts.stack,
    onViolation: (event) => {
      violationLog.push({ pkg: event.packageName, cap: event.capability, api: event.apiAccessed, stack: event.stack });
    },
  });

  if (!opts.quiet) {
    console.log(chalk.dim(`\n[Warden] > ${opts.label}`));

    const profileLabel    = opts.profile !== 'default' ? chalk.dim(` [${opts.profile}]`) : '';
    const modeLabel        = opts.enforce
      ? chalk.yellow.bold('[Warden] enforce mode active — violations will throw') + profileLabel
      : chalk.cyan.bold('[Warden] observation mode — violations will be logged') + profileLabel;
    console.log('\n' + modeLabel + '\n');
  }

  // Install CJS hook (Module._load)
  const uninstallCjs = installModuleLoaderHook(opts.lockfile, opts.enforce, onViolation, opts.profile);

  // Install ESM hook (module.register) — works for import() and ESM scripts
  const uninstallEsm = installEsmLoaderHook(opts.lockfile, opts.enforce, esmOnViolation, opts.profile);

  // Detect whether the target script is ESM
  const isEsm = isEsmScript(scriptPath);

  let timeoutHandle: ReturnType<typeof setTimeout> | null = null;
  if (opts.timeoutMs > 0) {
    timeoutHandle = setTimeout(() => {
      console.error(chalk.red(`\n[Warden] Timeout: script exceeded ${opts.timeoutMs}ms`));
      process.exit(1);
    }, opts.timeoutMs);
    timeoutHandle.unref();
  }

  let exitCode = 0;
  try {
    if (isEsm) {
      await nativeImport(pathToFileURL(scriptPath).href);
    } else {
      require(scriptPath);
    }
  } catch (err) {
    console.error(chalk.red(`\n[Warden] Script exited with error: ${(err as Error).message}`));
    exitCode = 1;
  } finally {
    if (timeoutHandle) clearTimeout(timeoutHandle);
    uninstallCjs();
    // Drain pending ESM violation port messages before unregistering listeners.
    // Port messages from the loader thread are macrotasks — one setImmediate tick
    // lets the poll phase process them before we remove the listener.
    if (isEsm) {
      await new Promise<void>(resolve => setImmediate(resolve));
    }
    uninstallEsm();
    if (!opts.quiet) {
      if (violationLog.length > 0) {
        console.log(chalk.bold(`\n[Warden] ${violationLog.length} violation(s) recorded:`));
        for (const v of violationLog) {
          console.log(`  ${chalk.red('-')} ${v.pkg} → ${v.api} (${v.cap})`);
        }
      } else {
        console.log(chalk.green('\n[Warden] No capability violations detected.'));
      }
    }
  }

  return { exitCode, violations: violationLog };
}

export function isEsmScript(scriptPath: string): boolean {
  if (scriptPath.endsWith('.mjs')) return true;
  if (scriptPath.endsWith('.cjs')) return false;
  // Check nearest package.json for "type": "module"
  let dir = path.dirname(scriptPath);
  for (let i = 0; i < 5; i++) {
    const pkgPath = path.join(dir, 'package.json');
    if (fs.existsSync(pkgPath)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { type?: string };
        return pkg.type === 'module';
      } catch { break; }
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return false;
}
