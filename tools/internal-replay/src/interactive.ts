import * as clack from '@clack/prompts';
import { resolveToolEnvDefaults } from '@memwal/tools-shared/env';
import type { NetworkName } from '@memwal/tools-shared/network';
import {
  createDatabaseWizardControls,
  createPromptSession,
  renderModeDescriptionNote,
  runReviewEditLoop,
  type InteractiveIo,
} from '@memwal/tools-shared/prompts';
import { createSecretTracker, maskDatabaseUrl } from '@memwal/tools-shared/scrub';
import {
  REPLAY_CLI_MODES,
  REPLAY_MODE_SPECS,
  type ParsedReplayArgs,
} from './cli-modes.js';
import { promptEmitSqlWizard, promptTag } from './interactive-emit.js';
import type { ReplayCliMode } from './types.js';

export async function promptSelectReplayMode(
  io: InteractiveIo = {},
): Promise<ReplayCliMode | null> {
  const session = createPromptSession(io, () => []);
  try {
    await session.settleStartupWarnings();
    if (!io.skipIntro) clack.intro('MemWal Failed Remember-Job Replay', session.common);
    return await session.runPrompt(() =>
      clack.select<ReplayCliMode>({
        ...session.common,
        message: 'Select a replay mode:',
        options: REPLAY_CLI_MODES.map((id) => ({
          value: id,
          label: `${REPLAY_MODE_SPECS[id].emoji} ${id}`,
          hint: REPLAY_MODE_SPECS[id].summary,
        })),
      }),
    );
  } finally {
    session.close();
  }
}

export async function promptInteractiveReplayOptions(
  mode: ReplayCliMode,
  initial: ParsedReplayArgs,
  io: InteractiveIo = {},
): Promise<ParsedReplayArgs | null> {
  if (mode === 'emit-sql') return promptEmitSqlWizard(initial, io);

  const envCopy: NodeJS.ProcessEnv = { ...(io.env ?? process.env) };
  const secrets = createSecretTracker(envCopy);
  if (initial.interactiveDatabaseUrl) secrets.addDatabaseUrl(initial.interactiveDatabaseUrl);
  const session = createPromptSession(io, () => secrets.getTokens());

  try {
    await session.settleStartupWarnings();
    renderModeDescriptionNote(REPLAY_MODE_SPECS[mode], session.common);

    let network: NetworkName = initial.network;
    let execute = mode === 'run' ? initial.execute : false;
    let canary = initial.canary;
    const batchSize = initial.batchSize;
    let tag = initial.tag;

    const pickedNet = await session.runPrompt(() =>
      clack.select<NetworkName>({
        ...session.common,
        message: 'Target Sui network:',
        initialValue: network,
        options: [
          { value: 'mainnet', label: 'mainnet', hint: 'Production (never auto-loads implicit .env)' },
          { value: 'testnet', label: 'testnet', hint: 'Testnet / rehearsal' },
        ],
      }),
    );
    if (pickedNet === null) return null;
    network = pickedNet;

    const envRes = resolveToolEnvDefaults({
      network,
      explicitEnvFiles: initial.envFiles,
      noEnvFiles: initial.noEnvFiles,
      env: envCopy,
      startDirs: io.startDirs,
    });
    const envDbUrl = initial.interactiveDatabaseUrl || envCopy.TOOLS_REPLAY_DATABASE_URL || '';
    if (envDbUrl) secrets.addDatabaseUrl(envDbUrl);

    if (mode === 'run') {
      const execChoice = await session.runPrompt(() =>
        clack.select<'dry-run' | 'execute'>({
          ...session.common,
          message: 'Execution mode:',
          initialValue: execute ? 'execute' : 'dry-run',
          options: [
            { value: 'dry-run', label: 'Dry-run preview (recommended first)', hint: 'Read-only preview, zero mutations' },
            { value: 'execute', label: 'Live --execute', hint: 'Mutates Postgres under advisory lock + watermark check' },
          ],
        }),
      );
      if (execChoice === null) return null;
      execute = execChoice === 'execute';
    }

    const makeDbControls = (url: string, source: string, allowRemote: boolean) =>
      createDatabaseWizardControls({
        session,
        secrets,
        initialUrl: url,
        initialSource: source,
        initialAllowRemote: allowRemote,
        networkLabel: network,
        requireDirectLock: mode === 'run' && execute,
        defaultConfirmValue: false,
        env: envCopy,
        envVarName: 'TOOLS_REPLAY_DATABASE_URL',
      });
    let dbControls = makeDbControls(
      envDbUrl,
      initial.interactiveDatabaseUrl ? 'interactive input' : (envRes.keySources.TOOLS_REPLAY_DATABASE_URL ?? 'unset'),
      initial.allowProduction,
    );
    if (!(await dbControls.ensureValidAndConfirmed())) return null;

    const confirmed = await runReviewEditLoop<'db' | 'execute' | 'batch' | 'tag'>({
      session,
      reviewTitle: `Review ${REPLAY_MODE_SPECS[mode].title} Configuration`,
      getRows: () => [
        ['Mode', mode, 'selected'],
        ['Network', network, 'selected'],
        ['Database host', maskDatabaseUrl(dbControls.databaseUrl), dbControls.dbSource],
        ['Allow production', String(dbControls.allowRemote), dbControls.allowRemoteSource],
        ...(mode === 'run'
          ? [
              ['Execution', execute ? 'LIVE --execute' : 'DRY-RUN', 'selected'],
              ['Canary / Batch size', `${canary} / ${batchSize}`, 'configured'],
              ['Replay tag', tag, 'configured'],
            ]
          : []),
      ],
      confirmMessage: () =>
        mode === 'run' && execute
          ? '⚠️  Proceed with LIVE --execute replay (mutates Postgres under advisory lock)?'
          : `Run ${mode}?`,
      confirmInitialValue: () => !(mode === 'run' && execute),
      getEditOptions: () => [
        { value: 'db', label: 'TOOLS_REPLAY_DATABASE_URL', hint: maskDatabaseUrl(dbControls.databaseUrl) },
        ...(mode === 'run'
          ? [
              { value: 'execute' as const, label: 'Dry-run vs --execute', hint: execute ? 'execute' : 'dry-run' },
              ...(!initial.explicitIdsProvided
                ? [
                    {
                      value: 'batch' as const,
                      label: 'Canary / Batch size',
                      hint: `canary=${canary}, batch=${batchSize}`,
                    },
                  ]
                : []),
              { value: 'tag' as const, label: 'Replay tag', hint: tag },
            ]
          : []),
      ],
      onEditField: async (field) => {
        if (field === 'db') return dbControls.promptDb();
        if (field === 'execute') {
          const val = await session.runPrompt(() =>
            clack.confirm({ ...session.common, message: 'Enable LIVE --execute?', initialValue: execute }),
          );
          if (val === null) return false;
          execute = val;
          dbControls = makeDbControls(dbControls.databaseUrl, dbControls.dbSource, dbControls.allowRemote);
          return dbControls.ensureValidAndConfirmed();
        }
        if (field === 'batch') {
          const raw = await session.runPrompt(() =>
            clack.text({
              ...session.common,
              message: 'Canary count (0 for full replay with --batch-size):',
              initialValue: String(canary),
              validate: (v) => (/^\d+$/.test((v ?? '').trim()) ? undefined : 'Enter a non-negative integer'),
            }),
          );
          if (raw === null) return false;
          canary = Number(raw.trim());
          return true;
        }
        const nextTag = await promptTag(session, tag);
        if (nextTag === null) return false;
        tag = nextTag;
        return true;
      },
    });

    return confirmed
      ? {
          ...initial,
          mode,
          network,
          interactiveDatabaseUrl: dbControls.databaseUrl,
          allowProduction: dbControls.allowRemote,
          execute,
          dryRun: mode === 'run' && !execute,
          canary,
          batchSize,
          tag,
        }
      : null;
  } finally {
    session.close();
  }
}
