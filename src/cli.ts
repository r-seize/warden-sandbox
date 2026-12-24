#!/usr/bin/env node
import { Command } from 'commander';
import { VERSION } from './version';
import { registerScanCommand } from './commands/scan';
import { registerDiffCommand } from './commands/diff';
import { registerVerifyCommand } from './commands/verify';
import { registerApproveCommand } from './commands/approve';
import { registerRunCommand } from './commands/run';
import { registerStatusCommand } from './commands/status';
import { registerAuditCommand } from './commands/audit';
import { registerInstallCommand } from './commands/install';
import { registerUpdateCommand } from './commands/update';
import { registerExplainCommand } from './commands/explain';
import { registerInspectScriptCommand } from './commands/inspectScript';
import { registerProbeCommand } from './commands/probe';
import { registerUnapproveCommand } from './commands/unapprove';
import { registerGraphCommand } from './commands/graph';
import { registerIntegrityCommand } from './commands/integrity';
import { registerCiCommand } from './commands/ci';
import { registerReportCommand } from './commands/report';
import { registerWatchCommand } from './commands/watch';
import { registerConfigCommand } from './commands/config';

const program = new Command();

program
  .name('warden')
  .description('Runtime capability sandboxing for Node.js dependencies')
  .version(VERSION);

registerScanCommand(program);
registerDiffCommand(program);
registerVerifyCommand(program);
registerApproveCommand(program);
registerRunCommand(program);
registerStatusCommand(program);
registerAuditCommand(program);
registerInstallCommand(program);
registerUpdateCommand(program);
registerExplainCommand(program);
registerInspectScriptCommand(program);
registerProbeCommand(program);
registerUnapproveCommand(program);
registerGraphCommand(program);
registerIntegrityCommand(program);
registerCiCommand(program);
registerReportCommand(program);
registerWatchCommand(program);
registerConfigCommand(program);

program.parse();
