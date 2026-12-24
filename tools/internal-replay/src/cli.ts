#!/usr/bin/env node
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveToolEnvDefaults, resolveToolLogPath } from '@memwal/tools-shared/env';
import { resolveOutputFormat, type OutputStreamLike } from '@memwal/tools-shared/format';
import type { InteractiveIo } from '@memwal/tools-shared/prompts';
import { createSecretTracker, jsonStableScrubbed, scrubCredentials } from '@memwal/tools-shared/scrub';
import {
  buildReplayResumeCommand,
  buildReplayVerifyIdsCommand,
  formatReplayMainUsage,
  formatReplayModeUsage,
  parseReplayArgs,
  persistTargetIdsFile,
  type ParsedReplayArgs,
} from './cli-modes.js';
import {
  createReplayAdvisoryLock,
  createReplayDb,
  type AdvisoryLockHandle,
  type CreateReplayDbOptions,
  type ReplayDb,
} from './db.js';
import { emitReplaySql } from './emit-sql.js';
import { promptInteractiveReplayOptions, promptSelectReplayMode } from './interactive.js';
import { runAudit, runReplay, runVerify } from './runner.js';
import {
  REPLAY_NON_SECRET_JSON_KEYS,
  createReplayUi,
  handleReplayEvent,
  renderAuditSummary,
  renderReplaySummary,
  renderVerifySummary,
} from './ui.js';

export { emitReplaySql };

export interface ReplayCliDeps {
  stdout?: OutputStreamLike;
  stderr?: OutputStreamLike;
  env?: NodeJS.ProcessEnv;
  startDirs?: string[];
  isStdinTTY?: boolean;
  io?: InteractiveIo;
  createDb?: (options: CreateReplayDbOptions) => ReplayDb;
  createLock?: (databaseUrl: string, onLoss: (reason: string) => void) => AdvisoryLockHandle;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
  now?: () => number;
  signal?: AbortSignal;
  registerSignals?: boolean;
}

function writeLine(stream: OutputStreamLike, text: string): void {
  stream.write(text.endsWith('\n') ? text : `${text}\n`);
}

function pickWindowOpts(args: ParsedReplayArgs) {
  return {
    createdFrom: args.createdFrom,
    createdTo: args.createdTo,
    killedFrom: args.killedFrom,
    killedTo: args.killedTo,
    errorSubstring: args.errorSubstring,
    excludeIds: args.excludeIds,
    excludeOwners: args.excludeOwners,
    excludeAccounts: args.excludeAccounts,
  };
}

export async function runReplayCli(
  argv: readonly string[],
  deps: ReplayCliDeps = {},
): Promise<number> {
  const stdout = deps.stdout ?? process.stdout;
  const stderr = deps.stderr ?? process.stderr;
  const env: NodeJS.ProcessEnv = deps.env ? { ...deps.env } : { ...process.env };
  const secrets = createSecretTracker(env);
  let requestedFormat: 'auto' | 'pretty' | 'json' = 'auto';

  try {
    let args = parseReplayArgs(argv);
    requestedFormat = args.format;

    if (args.help) {
      writeLine(stdout, args.mode ? formatReplayModeUsage(args.mode) : formatReplayMainUsage());
      return 0;
    }

    const isInteractiveTty = Boolean(deps.isStdinTTY ?? process.stdin.isTTY) && Boolean(stdout.isTTY);
    let mode = args.mode;
    if (!mode) {
      if (args.ci || !isInteractiveTty) {
        writeLine(stdout, formatReplayMainUsage());
        return args.ci ? 1 : 0;
      }
      const chosen = await promptSelectReplayMode({ env, startDirs: deps.startDirs, ...deps.io });
      if (!chosen) return 130;
      mode = chosen;
      args = { ...args, mode: chosen, interactive: true };
    }

    if (args.interactive && !args.ci) {
      const updated = await promptInteractiveReplayOptions(mode, args, {
        env,
        startDirs: deps.startDirs,
        ...deps.io,
      });
      if (!updated) return 130;
      args = updated;
      mode = updated.mode ?? mode;
      if (args.interactiveDatabaseUrl) secrets.addDatabaseUrl(args.interactiveDatabaseUrl);
    }

    if (mode === 'emit-sql') {
      writeLine(stdout, emitReplaySql(args));
      return 0;
    }

    resolveToolEnvDefaults({
      network: args.network,
      explicitEnvFiles: args.envFiles,
      noEnvFiles: args.noEnvFiles,
      env,
      startDirs: deps.startDirs,
    });
    const envDatabaseUrl = env.TOOLS_REPLAY_DATABASE_URL ?? '';
    const hasInteractiveDbOverride = Boolean(
      args.interactiveDatabaseUrl && args.interactiveDatabaseUrl !== envDatabaseUrl,
    );
    const databaseUrl = args.interactiveDatabaseUrl ?? envDatabaseUrl;
    const suiGraphqlUrl = args.suiGraphqlUrl ?? env.SUI_GRAPHQL_URL;
    secrets.addDatabaseUrl(databaseUrl);
    secrets.addEndpointUrl(suiGraphqlUrl);

    const requireDirectLock = mode === 'run' && args.execute;
    const db = (deps.createDb ?? createReplayDb)({
      databaseUrl,
      allowProduction: args.allowProduction,
      requireDirectForAdvisoryLock: requireDirectLock,
      expectedDbIdentity: args.expectedDbIdentity,
      env,
    });
    if (args.expectedDbIdentity && db.identity !== args.expectedDbIdentity) {
      await db.close();
      throw new Error(
        `Database identity mismatch: expected ${args.expectedDbIdentity}, resolved ${db.identity}`,
      );
    }

    const controller = new AbortController();
    let caughtSignal: 'SIGINT' | 'SIGTERM' | null = null;
    const onSigInt = () => {
      caughtSignal = 'SIGINT';
      controller.abort(new Error('SIGINT'));
    };
    const onSigTerm = () => {
      caughtSignal = 'SIGTERM';
      controller.abort(new Error('SIGTERM'));
    };
    const registerSignals = deps.registerSignals ?? true;
    let signalsRegistered = false;
    let ui: ReturnType<typeof createReplayUi> | null = null;

    try {
      const logId = `${args.tag}-${new Date().toISOString().replace(/[:.]/g, '-')}`;
      const logPath = resolveToolLogPath({
        toolName: 'replay',
        mode,
        id: logId,
        stateDir: args.stateDir,
        startDirs: deps.startDirs,
      });
      ui = createReplayUi({
        format: args.format,
        stream: stdout,
        secrets,
        logPath,
        runHeader: `mode=${mode} network=${args.network} tag=${args.tag}`,
        interceptStderr: deps.stdout ? false : undefined,
      });
      if (registerSignals) {
        process.on('SIGINT', onSigInt);
        process.on('SIGTERM', onSigTerm);
        signalsRegistered = true;
      }
      const effectiveSignal = deps.signal
        ? AbortSignal.any([deps.signal, controller.signal])
        : controller.signal;

      const logDir = path.dirname(logPath);
      const isLiveExecute = mode === 'run' && args.execute;
      const persistedIdsFile =
        args.ids.length > 0 &&
        ((isLiveExecute && Boolean(args.idsFile)) ||
          (args.ids.length > 5 && !(args.idsFile && !args.hasInlineIds)))
          ? persistTargetIdsFile(logDir, `${mode}-${logId}-target-ids.json`, args.ids)
          : undefined;
      let resumeCmd = buildReplayResumeCommand(args, {
        persistedIdsFile,
        hasInteractiveDbOverride,
        databaseIdentity: db.identity,
      });
      ui.renderInterruptBanner({
        message:
          mode === 'run' && args.execute
            ? 'Ctrl-C stops new batch enqueues, finishes the current poll check, and releases the Postgres advisory lock.'
            : 'Read-only / dry-run command. Safe to interrupt at any time.',
        ...(resumeCmd ? { resumeLabel: 'Resume / re-run command:', resumeCommand: resumeCmd } : {}),
      });

      const activeUi = ui;
      const commonDeps = {
        db,
        fetchImpl: deps.fetchImpl,
        sleep: deps.sleep,
        now: deps.now,
        signal: effectiveSignal,
        onEvent: (ev: Parameters<typeof handleReplayEvent>[1]) => {
          if (ev.stage === 'plan' && mode === 'run' && args.execute && args.canary > 0 && ev.targetIds.length > 0) {
            const canaryFile = persistTargetIdsFile(logDir, `${mode}-${logId}-canary-ids.json`, ev.targetIds);
            resumeCmd = buildReplayVerifyIdsCommand(args, canaryFile, {
              databaseIdentity: db.identity,
              hasInteractiveDbOverride,
            });
          }
          handleReplayEvent(activeUi, ev);
        },
      };
      const windowOpts = pickWindowOpts(args);

      if (mode === 'audit') {
        const res = await runAudit({ network: args.network, suiGraphqlUrl, ...windowOpts }, commonDeps);
        renderAuditSummary(activeUi, res);
        return 0;
      }

      if (mode === 'verify') {
        const res = await runVerify(
          { network: args.network, ...windowOpts, tag: args.tag, ids: args.ids },
          commonDeps,
        );
        renderVerifySummary(activeUi, res);
        return res.ok ? 0 : 1;
      }

      const res = await runReplay(
        { ...windowOpts, ...args, suiGraphqlUrl },
        {
          ...commonDeps,
          createAdvisoryLock: (onLoss) =>
            deps.createLock
              ? deps.createLock(databaseUrl, onLoss)
              : createReplayAdvisoryLock(databaseUrl, onLoss, { env }),
        },
      );
      renderReplaySummary(activeUi, res, resumeCmd);
      return res.interrupted ? (caughtSignal === 'SIGTERM' ? 143 : 130) : 0;
    } finally {
      if (signalsRegistered) {
        process.off('SIGINT', onSigInt);
        process.off('SIGTERM', onSigTerm);
      }
      ui?.close();
      await db.close();
    }
  } catch (err) {
    const cleanMsg = secrets.scrub(err instanceof Error ? err.message : String(err));
    if (resolveOutputFormat(requestedFormat, Boolean(stdout.isTTY)) === 'json') {
      writeLine(
        stdout,
        jsonStableScrubbed(
          { at: new Date().toISOString(), event: 'fatal', error: cleanMsg },
          secrets.scrub,
          scrubCredentials,
          REPLAY_NON_SECRET_JSON_KEYS,
        ),
      );
    } else {
      writeLine(stderr, `Error: ${cleanMsg}`);
    }
    return 1;
  }
}

const isEntrypoint = Boolean(
  process.argv[1] && path.resolve(fileURLToPath(import.meta.url)) === path.resolve(process.argv[1]),
);
if (isEntrypoint) {
  runReplayCli(process.argv.slice(2)).then((code) => {
    if (code !== 0) process.exitCode = code;
  });
}
