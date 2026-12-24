# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1] - 2026-12-24

### Changed
- Split the monolithic `src/cli.ts` (~2460 lines) into one file per command under `src/commands/`, plus shared helpers under `src/lib/`. `cli.ts` is now a thin entrypoint that registers each command. No behavior change.

### Fixed
- `warden install --lifecycle block`: re-running against a package already marked `lifecycleApproved` executed its life-cycle script with no sandbox enforcement at all. Enforcement now also applies in `block` mode once a package is approved.
- `warden ci --baseline <ref>`: the ref was interpolated directly into a `git show` argument; a ref starting with `-` could be parsed as a git flag instead of a ref. Rejected up front.

## [0.2.0] - 2026-12-04

### Added
- **Life-cycle sandbox (`warden install --lifecycle`)**: `warden install --lifecycle <observe|sandbox|block>` (and `--lifecycle-timeout <ms>`) intercepts `preinstall`/`install`/`postinstall` scripts instead of letting the package manager run them unmonitored.
  - `observe`: runs scripts and records what they do, never blocks.
  - `sandbox`: runs the `node <file>.js` case under the same Compartment enforcement as `warden run`, blocking on the first undeclared capability.
  - `block`: refuses to run a script until it's explicitly approved (`allow-once` / `allow-always` / `skip`), defaulting to `skip` in non-interactive sessions.
  - Non-sandboxable scripts (anything that isn't a direct `node <file>.js` call — shell pipelines, `curl | bash`, etc.) are never auto-run under `sandbox`/`block`; they always require an explicit decision, with their static risk patterns surfaced either way.
  - Adds `lifecyclePolicy`, `lifecycleApproved`, `lifecycleViolations` to the lockfile. Any observed violation forces the package to `pending-review`.
  - Also wired into `warden inspect-script --lifecycle <mode>`.
  - Omitting `--lifecycle` entirely leaves `warden install` behaving exactly as before this feature existed.
- **`warden probe`**: `warden probe [pkg] [--all] [--enforce] [--timeout <ms>] [--json]` actually loads a package's real entry point (`require()`/`import`, exactly as your application would) and observes which capabilities fire for real — catching what static AST scanning is honest about missing (a dynamic `require(someFunctionCall())`, a module name built at runtime, light obfuscation).
  - Results are stored in `observedCapabilities`, separate from the statically declared `capabilities`. Any capability observed but not statically declared forces `pending-review`.
  - Explicitly documented as a runtime sample, not a coverage guarantee — a clean result means "nothing fired during this one load," never "this package can't do anything else."
- **Granular CI (`warden ci`)**:
  - `--fail-on <check>` (repeatable): `new-capability`, `lifecycle-script`, `typosquat`, `unanalyzable`, `native`. Also settable via `ci.failOn` in `.wardenrc.json`.
  - `--baseline <ref>`: compares the current lockfile against the one committed at a given git ref (tag/commit/branch). Combined with `--fail-on`, only new occurrences since that baseline count — pre-existing issues are grandfathered in. Used alone, it's purely informational. Also settable via `ci.baseline`.
  - `audit --json` now also reports `unanalyzablePackages`.
- New lockfile fields: `unanalyzable` (boolean, tracked separately from `status`), `observedCapabilities`, `lifecyclePolicy`, `lifecycleApproved`, `lifecycleViolations`.
- New `.wardenrc.json` fields: `lifecyclePolicy`, `ci.failOn`, `ci.baseline`.

### Documentation
- New README section: "What's proven, observed, and statically detected" — a clear three-way distinction between static detection, runtime observation, and what Warden never claims to prove.
- Corrected a pre-existing doc bug where `unanalyzable` was listed as a possible `status` value (it was dead/unreachable) — now documented as the separate boolean it actually is.

## [0.1.6] - 2026-11-16

### Added
- `warden integrity`: support for pnpm (`pnpm-lock.yaml`) and yarn (`yarn.lock`) lockfiles in addition to `package-lock.json`, with scope confusion detection (a scoped package `@acme/x` resolving from the public npm registry instead of a declared private registry).
- Static risk analysis of non-node life-cycle scripts (`preinstall`/`install`/`postinstall`): flags patterns such as `curl | bash`, writes to sensitive paths, etc.
- Evasion/obfuscation pattern detection (base64 decoding, `X.constructor.constructor(...)`) in scanned code.
- `warden ci --strict`: a stricter CI gate.
- `warden approve --interactive`: interactive, package-by-package approval.
- Configurable typosquat detection: `typosquatAllowlist` and `typosquatMaxDistance` in `.wardenrc.json`.

### Changed
- License BSD-2-Clause → BSD-3-Clause.

## [0.1.5] - 2026-10-21

### Fixed — typosquat detection was never actually enforced
The typosquat detection added in v0.1.3 looked like it worked (the warning showed up in `warden scan`'s terminal output), but three separate bugs meant it never actually blocked anything in the one place that matters: `warden verify` / `warden ci`, the commands your CI pipeline runs.

- **Root cause — stale scan cache.** `scanPackage()` returned a cached result as-is whenever the content hash matched, without ever refreshing `typosquatOf` or `lifecycleScripts` — even though both are cheap to recompute and don't require re-scanning any file. A package scanned once kept serving that exact verdict forever, even after upgrading Warden to a version with a larger typosquat list.
- **`mergeLockfile` ignored typosquat matches entirely.** Only new capabilities forced a package back to `pending-review`; a typosquat match on an otherwise-unchanged, already-approved package left its status untouched.
- **`warden verify` never checked `typosquatOf`, and `warden audit --fix` could auto-approve a typosquat.** Verify only compared capabilities and the previously-committed status; audit's "low-risk only" auto-approve used `capabilities.every(...)`, which is vacuously true for a typosquat with zero declared capabilities — exactly the common case, since looking harmless is the point of a typosquat.

Net effect before this fix: any lockfile entry approved before v0.1.3 (i.e. everyone upgrading at the time) got zero CI protection from typosquat detection, no matter how long `warden verify`/`warden ci` kept running.

All three are fixed and covered end-to-end:
- Scan results now always refresh `typosquatOf`/`lifecycleScripts` on a cache hit (`capabilities` are still served from cache — that part's unaffected).
- `mergeLockfile` forces `pending-review` on a newly-detected typosquat, on both the unchanged-content and changed-content paths, and drops any stale narrow `--capability` approval.
- `warden verify` now raises a dedicated violation (new SARIF/JUnit rule `WARDEN005`) when a package's live scan shows a typosquat the committed lockfile doesn't yet record.
- `warden audit --fix` now excludes any package with `typosquatOf` set, regardless of its declared capabilities.

**Upgrade note:** after upgrading, run `warden scan` (or `warden verify`) once — any already-approved dependency that matches the typosquat list will flip back to `pending-review` and need an explicit `warden approve` (or `warden unapprove` if you want to investigate it first).

## [0.1.4] - 2026-10-18

### Added
- **New detection: global `fetch()` and `WebSocket`.** `fetch()` has been available natively since Node 18 — no `require`/`import` needed — so a package could make network requests completely invisibly to the scanner.
  - Detects `fetch(...)`, `globalThis.fetch(...)`, `global.fetch(...)`, `self.fetch(...)`, and `new WebSocket(...)` as the `network` capability.
  - Covered in both the main AST engine and the regex heuristic fallback (oversized or unparseable files).
  - Safety check: if `fetch`/`WebSocket` is locally redefined anywhere in the file (a variable, function parameter, class, or import), it's not flagged — avoids false positives on test-mocking or polyfill code.

### Changed
- **Risk score now reflects typosquats and install scripts.** `riskScore()` adds +50 when the package is a likely typosquat, and +15 when it declares a `preinstall`/`install`/`postinstall` script. A zero-capability typosquat now reaches 70+ → CRITICAL, instead of blending into the crowd.
- **`warden diff` can no longer miss a silent typosquat.** A new typosquatted package, or one with an install-time script, now shows up in `warden diff` even with zero capabilities. New diff kind `risk-flag-changed` also catches when an already-approved package newly becomes suspicious (a fresh typosquat match or a newly added script), even with no capability change.

**Upgrade note:** no lockfile format changes — this only affects how existing fields (`typosquatOf`, `lifecycleScripts`) are scored and surfaced in diff/report.

## [0.1.3] - 2026-10-11

### Fixed
- **Critical: `warden scan` silently skipped every package under pnpm.** pnpm (and npm/yarn workspaces) link packages into `node_modules` via symlinks, and `Dirent.isDirectory()` returns `false` for a symlink — so package discovery, JS file collection, and native-addon detection were all skipping symlinked packages entirely. A pnpm project could scan as "0 packages" with no warning. Fixed across `discoverPackages`, `collectJsFiles`, and `hasNativeAddon`.
- `warden verify --json` / `--sarif` / `--junit` leaked a human-readable banner and progress bar into stdout before the machine-readable output, breaking anything parsing it programmatically.
- `warden integrity`'s documented exit code (was 2, actually 1 — now documented correctly).
- Duplicated version string (`cli.ts`, SARIF report) — now read once from `package.json`.

### Added
- `warden ci` — runs integrity + verify + audit as a single CI gate with one exit code, instead of chaining three commands. Skips integrity gracefully (not a failure) when there's no `package-lock.json`. Supports `--json`.
- `warden inspect-script <pkg> [script]` — reviews a package's `preinstall`/`install`/`postinstall` script before you approve it. Sandbox-runs it through the same observation/enforcement hooks as `warden run` when it's a direct `node <file>.js` invocation; otherwise prints the raw command for manual review instead of guessing or running it unsandboxed.
- Typosquat detection — flags package names a one-character edit away from a small, curated list of popular packages (e.g. `lodahs` vs `lodash`), surfaced in `warden scan`, `warden audit`, and `warden report`.
- Static resolution of simple dynamic `require()`/`import()` — resolves a const-bound literal, a no-interpolation template literal, or a `+` concatenation of either (e.g. `const MOD = 'child_' + 'process'; require(MOD)`), reducing false pending-reviews from the AST scanner's previous all-or-nothing literal check.
- Monorepo / workspace scanning — `scan`, `diff`, `verify`, `install`, `update`, `watch`, and `approve --rescan` now also scan (and watch) every workspace package's own `node_modules`, discovered from `package.json` (`workspaces`) or `pnpm-workspace.yaml`.
- Life-cycle script visibility — packages declaring `preinstall`/`install`/`postinstall` are flagged in `warden scan`, `warden audit`, and `warden report` (install-time scripts are never sandboxed; see `warden inspect-script`).
- Configurable registry allowlist — `warden integrity` trusts `registry.npmjs.org`/`registry.yarnpkg.com` by default; add a private registry via `registries` in `.wardenrc.json` (also prompted by `warden config init`).

### Changed
- Deduplicated the CJS Compartment-evaluation path shared by the top-level require hook and the controlled require passed into each Compartment (`moduleLoaderHook.ts`) — one code path instead of two near-identical copies.

**Upgrade note:** no lockfile format changes required — `warden.lock.json` gains two new optional fields (`lifecycleScripts`, `typosquatOf`); existing lockfiles remain valid as-is.

## [0.1.2] - 2026-09-05

### Added
- **ESM capability detection.** The static analyser previously missed all ESM syntax. The new `astEngine.ts` now handles `import x from`, `import { a } from`, `import * as x from`, `export { x } from`, `export * from`, and dynamic `import()` — on top of the existing `require()` support. Packages that only use ESM imports are now correctly profiled.
- New CLI flags:
  | Command | New flag | Description |
  |---|---|---|
  | `warden scan` | `--verbose` | Per-package timing, file count, cache hit/miss |
  | `warden run` | `--json` | Structured NDJSON violation log |
  | `warden run` | `--on-violation log\|block\|prompt` | Control violation behaviour |
  | `warden run` | `--stack` | Attach V8 stack trace to violations |
  | `warden verify` | `--junit` | JUnit XML for Jenkins / GitLab CI |
  | `warden config` | `recommend` | Generate `.wardenrc.json` from project type |

### Changed
- Exit codes standardised: `0` success, `1` policy violation, `2` runtime error (was mixing 1 and 2 before).
- Project upgraded from TS 5.9 to TS 7.0. `moduleResolution` migrated from the removed `node`/`node10` to `bundler`, which correctly handles exports-field packages without enforcing the CJS/ESM boundary at compile time.

### Fixed
- ESM violation race condition — violations sent via `MessagePort` from the loader thread were silently dropped because `removeAllListeners()` ran before the messages arrived. Fixed with a `setImmediate` drain.
- `process.exit` sandbox escape — `process.exit` was passed through to compartments; it now triggers a violation and throws instead.
- `clearCompartmentCache` resetting lockdown — `lockdown()` is a one-way operation; removing `lockdownDone = false` prevents a silent no-op on the next call.
- Double progress callback in sequential scan fallback.
- Lockfile JSON parse errors now include the file path and a `warden scan` hint.

**Upgrade note:** no lockfile format changes. Run `warden scan` after upgrading to pick up the improved ESM detection for packages that were previously under-detected.

## [0.1.1] - 2026-08-13

### Added
- **`warden report`** — generates a full Markdown security report from the current lockfile. Includes a risk-scored table of all packages, packages pending review, and a capability breakdown (`warden report`, `warden report --output security/warden-report.md`).
- **`warden watch`** — watches `node_modules` for filesystem changes and automatically rescans when dependencies change. Reports a capability diff after each change and warns if new capabilities are detected. Changes are debounced by 1 second.
- **SARIF output for `warden verify`** — `--sarif` emits SARIF 2.1.0 JSON, compatible with GitHub Advanced Security and code scanning.
- **Risk scores** — every package now has a numeric risk score (0–100) and a label (`NONE`/`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`) computed from its capabilities and approval status, visible in `warden audit` and `warden report`.
  | Label | Score range |
  |---|---|
  | NONE | 0 |
  | LOW | 1–19 |
  | MEDIUM | 20–39 |
  | HIGH | 40–69 |
  | CRITICAL | 70–100 |
- **pnpm and yarn support** — `warden install` and `warden update` now auto-detect the package manager: pnpm if `pnpm-lock.yaml` is present, yarn if `yarn.lock` is present, npm otherwise.
- **Shared global cache** (`~/.warden/cache/`) — scan results are now persisted to a shared cache; after a package has been scanned once on a machine, subsequent scans of the same version across any project are instant.

## [0.1.0] - 2026-08-02

Initial release — runtime capability sandboxing for Node.js dependencies.

Warden scans your `node_modules` with static AST analysis, generates a lockfile of declared capabilities per package, and in enforcement mode isolates each dependency so compromised packages cannot access the network, filesystem, or environment variables they never declared needing.

### Added
- Static AST analysis across all JS/CJS files: detects `network`, `filesystem`, `process-spawn`, `env-access`, `dynamic-code`, and `native-binding` capabilities.
- Incremental scans: SHA-256 hash per package, skips unchanged packages.
- Approval workflow: packages must be explicitly reviewed before enforcement.
- CJS enforcement via `Module._load` hook + `ses` Compartments.
- ESM enforcement via `module.register()` loader hooks (Node.js >= 18.19).
- Per-package capability overrides: `--capability` and `--deny` flags.
- Three profiles: `strict`, `default`, `lenient`.
- `warden install` / `warden update` wrappers that auto-rescan after npm.
- `warden explain`: file + line evidence for each capability detection.
- `warden graph`: dependency tree with capability annotations.
- `warden integrity`: detects non-registry installs and missing hashes.
- `.wardenrc.json` for project-level defaults.

[0.2.1]: https://github.com/r-seize/warden-sandbox/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/r-seize/warden-sandbox/compare/v0.1.6...v0.2.0
[0.1.6]: https://github.com/r-seize/warden-sandbox/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/r-seize/warden-sandbox/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/r-seize/warden-sandbox/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/r-seize/warden-sandbox/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/r-seize/warden-sandbox/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/r-seize/warden-sandbox/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/r-seize/warden-sandbox/releases/tag/v0.1.0
