import { existsSync } from 'node:fs';
import path from 'node:path';
import type { Writable } from 'node:stream';
import * as clack from '@clack/prompts';
import {
  createDatabaseWizardControls,
  createPromptSession,
  renderModeDescriptionNote as renderSharedModeDescriptionNote,
  runReviewEditLoop,
  type InteractiveIo,
  type PromptSession,
} from '@memwal/tools-shared/prompts';
import { createSecretTracker } from '@memwal/tools-shared/scrub';
import {
  CLI_MODES,
  CLI_MODE_SPECS,
  parseOptionalNonNegInt,
  parsePositiveInt,
  type CliMode,
} from './cli-modes.js';
import type { CliOptions } from './cli.js';
import {
  parseOwnerAddresses,
  resolveCliEnvDefaults,
  resolveDefaultSeedStateDir,
  resolveDefaultStateDir,
} from './env.js';
import { MAX_WALRUS_EPOCHS } from './network.js';
import type { SeedCliOptions } from './rehearsal-seed.js';
import { cleanError } from './retry.js';
import { RenewalStore, resolveStateDir, validateRunId, type RunMode } from './store.js';
import { maskDatabaseUrl } from './ui.js';

export type { InteractiveIo };

function resolveStateDirSource(
  stateDir: string,
  env: NodeJS.ProcessEnv,
  defaultDir = resolveDefaultStateDir(),
  usesEnvOverride = true,
): string {
  if (usesEnvOverride) {
    const envDir = env.MEMWAL_RENEWAL_STATE_DIR?.trim();
    if (envDir && path.resolve(envDir) === stateDir) {
      return 'MEMWAL_RENEWAL_STATE_DIR';
    }
  }
  if (path.resolve(defaultDir) === stateDir) {
    return 'default';
  }
  return 'CLI --state-dir';
}

async function promptWritersFileInput(params: {
  session: PromptSession;
  currentPath: string | undefined;
  sourceLabel: string;
  label: string;
  placeholder: string;
}): Promise<{ writersFile: string; source: string } | null> {
  const { session, currentPath, sourceLabel, label, placeholder } = params;
  const writersInput = await session.runPrompt(() =>
    clack.text({
      ...session.common,
      message: `${label} [${sourceLabel}]:`,
      initialValue: currentPath ?? '',
      placeholder,
      validate: (v) => {
        const trimmed = (v ?? '').trim();
        if (!trimmed) return 'Writers file path is required';
        if (!existsSync(path.resolve(trimmed))) return `File not found: ${path.resolve(trimmed)}`;
        return undefined;
      },
    }),
  );
  if (writersInput === null) return null;
  const resolved = path.resolve(writersInput.trim());
  return {
    writersFile: resolved,
    source: resolved === currentPath ? sourceLabel : 'interactive input',
  };
}

/** Print a concise ~80-word overview of what the selected CLI mode does before prompting its args. */
export function renderModeDescriptionNote(
  mode: CliMode,
  common: { output?: Writable } = {},
): void {
  renderSharedModeDescriptionNote(CLI_MODE_SPECS[mode], common);
}

/** Step 1 when launching interactively without a mode: ask which CLI mode to run first. */
export async function promptSelectCliMode(io: InteractiveIo = {}): Promise<CliMode | null> {
  const secrets = createSecretTracker(io.env ?? process.env);
  const session = createPromptSession(io, secrets.getTokens);
  try {
    if (!io.skipIntro) {
      clack.intro('🎛️  MemWal Storage Renewal — Interactive Mode', session.common);
    }
    await session.settleStartupWarnings();
    return await session.runPrompt(() =>
      clack.select<CliMode>({
        ...session.common,
        message: 'Select CLI mode:',
        options: CLI_MODES.map((id) => {
          const spec = CLI_MODE_SPECS[id];
          return {
            value: id,
            label: id,
            hint: spec.summary,
          };
        }),
      }),
    );
  } finally {
    session.close();
  }
}

/** Interactive wizard for `plan` and `run` modes showing only relevant args for the selected mode. */
export async function promptInteractivePlanOrRun(
  mode: 'plan' | 'run',
  initial: CliOptions,
  io: InteractiveIo = {},
): Promise<{ opts: CliOptions; databaseUrl?: string } | null> {
  const env = io.env ?? process.env;
  const secrets = createSecretTracker(env);
  const session = createPromptSession(io, secrets.getTokens);

  try {
    if (!io.skipIntro) {
      clack.intro(
        `${mode === 'run' ? '🚀' : '📋'} MemWal Storage Renewal — ${mode === 'run' ? 'Run' : 'Plan'} Mode`,
        session.common,
      );
    }
    renderModeDescriptionNote(mode, session.common);
    await session.settleStartupWarnings();

    // 1. Network
    const network = await session.runPrompt(() =>
      clack.select<'testnet' | 'mainnet'>({
        ...session.common,
        message: 'Target network:',
        initialValue: initial.network,
        options: [
          { value: 'testnet', label: 'testnet', hint: 'Default 5 renewal epochs; auto-loads repo .env & writers.testnet.json' },
          { value: 'mainnet', label: 'mainnet', hint: 'Default 15 renewal epochs; explicit env/writers only' },
        ],
      }),
    );
    if (network === null) return null;

    const envCopy: NodeJS.ProcessEnv = { ...env };
    const envDefaults = resolveCliEnvDefaults({
      env: envCopy,
      startDirs: io.startDirs,
      explicitEnvFiles: initial.envFiles,
      noEnvFiles: initial.noEnvFiles,
      network,
    });
    const dbFromShell = Boolean(env.TOOLS_RENEWAL_DATABASE_URL?.trim());
    const initialDbUrl = envCopy.TOOLS_RENEWAL_DATABASE_URL?.trim() || '';
    secrets.addDatabaseUrl(initialDbUrl);
    const dbSourceInitial = dbFromShell
      ? 'shell env'
      : envDefaults.loadedEnvFiles.length > 0 && initialDbUrl
        ? path.basename(envDefaults.loadedEnvFiles[0])
        : 'missing';

    // 2. State dir & run state hydration
    let stateDir = initial.stateDirOverride
      ? resolveStateDir(initial.stateDirOverride)
      : envCopy.MEMWAL_RENEWAL_STATE_DIR?.trim()
        ? path.resolve(envCopy.MEMWAL_RENEWAL_STATE_DIR.trim())
        : resolveStateDir(initial.stateDir);
    let stateDirSource = resolveStateDirSource(stateDir, envCopy);

    const defaultInteractiveEpochs = initial.renewalEpochsExplicit
      ? initial.renewalEpochs
      : network === 'mainnet'
        ? 15
        : 5;

    let runId = initial.runId;
    let newRun = initial.newRun;
    let runStrategy: RunMode = initial.mode;
    let count = initial.count;
    let renewalEpochs = defaultInteractiveEpochs;
    let maxEndEpoch = initial.maxEndEpoch;
    let owners = [...initial.owners];
    let ownersFile = initial.ownersFile;
    const optOutFile = initial.optOutFile;
    let resumingSavedRun = false;

    const resetToUnresumedCohort = () => {
      resumingSavedRun = false;
      runStrategy = initial.mode;
      count = initial.count;
      renewalEpochs = defaultInteractiveEpochs;
      maxEndEpoch = initial.maxEndEpoch;
      owners = [...initial.owners];
      ownersFile = initial.ownersFile;
    };

    const hydrateSavedRun = (
      saved: NonNullable<ReturnType<RenewalStore['getRun']>>,
    ): void => {
      runId = saved.runId;
      newRun = false;
      runStrategy = saved.runMode;
      count = saved.targetCount;
      renewalEpochs = saved.renewalEpochs;
      maxEndEpoch = saved.maxEndEpoch;
      owners = [...saved.targetOwners];
      ownersFile = undefined;
      resumingSavedRun = true;
    };

    const validateRunForResume = (
      store: RenewalStore,
      candidateId: string,
    ): { error?: string; saved?: NonNullable<ReturnType<RenewalStore['getRun']>> } => {
      const saved = store.getRun(candidateId);
      if (!saved) return {};
      if (saved.network !== network) {
        return {
          error: `Run ${candidateId} belongs to ${saved.network}, not ${network}`,
        };
      }
      if (saved.status === 'complete') {
        return {
          error: `Run ${candidateId} is already complete and cannot be resumed`,
        };
      }
      return { saved };
    };

    const inspectRunStore = async (dir: string, fromStateDirChange: boolean): Promise<boolean> => {
      if (mode !== 'run') return true;
      const roStore = new RenewalStore(dir, { readOnly: true });
      try {
        // When an explicit runId is active (e.g. CLI --run-id), validate and hydrate it from this store.
        if (runId) {
          const check = validateRunForResume(roStore, runId);
          if (check.error) {
            if (!fromStateDirChange) {
              throw new Error(check.error);
            }
            clack.log.warn(`⚠️ ${check.error} — clearing run ID selection for ${dir}.`, {
              ...session.common,
              spacing: 1,
            });
            runId = undefined;
            newRun = false;
            if (resumingSavedRun) resetToUnresumedCohort();
          } else if (check.saved) {
            hydrateSavedRun(check.saved);
            return true;
          } else {
            resumingSavedRun = false;
            return true;
          }
        }

        if (newRun && !fromStateDirChange) {
          return true;
        }

        const incomplete = roStore.getLatestIncompleteRun(network);
        if (!incomplete) {
          if (fromStateDirChange) {
            resumingSavedRun = false;
          }
          return true;
        }

        const resumeChoice = await session.runPrompt(() =>
          clack.select<'resume' | 'new' | 'custom'>({
            ...session.common,
            message: `Incomplete ${network} run found (${incomplete.runId}):`,
            initialValue: 'resume',
            options: [
              {
                value: 'resume',
                label: `Resume ${incomplete.runId}`,
                hint: `mode=${incomplete.runMode}, count=${incomplete.targetCount}, epochs=${incomplete.renewalEpochs}`,
              },
              { value: 'new', label: 'Start a fresh run (--new-run)', hint: 'Create a new run ID' },
              {
                value: 'custom',
                label: 'Specify another --run-id',
                hint: 'Resume an existing run ID or enter a new named run ID',
              },
            ],
          }),
        );
        if (resumeChoice === null) return false;
        if (resumeChoice === 'resume') {
          hydrateSavedRun(incomplete);
          return true;
        }
        if (resumeChoice === 'new') {
          runId = undefined;
          newRun = true;
          if (resumingSavedRun) resetToUnresumedCohort();
          return true;
        }

        const customId = await session.runPrompt(() =>
          clack.text({
            ...session.common,
            message: 'Run ID (existing incomplete run to resume, or a new named ID):',
            validate: (v) => {
              let validId: string;
              try {
                validId = validateRunId(v ?? '');
              } catch (err) {
                return cleanError(err);
              }
              return validateRunForResume(roStore, validId).error;
            },
          }),
        );
        if (customId === null) return false;
        const validatedId = validateRunId(customId);
        const customCheck = validateRunForResume(roStore, validatedId);
        if (customCheck.saved) {
          hydrateSavedRun(customCheck.saved);
        } else {
          runId = validatedId;
          newRun = false;
          if (resumingSavedRun) resetToUnresumedCohort();
        }
        return true;
      } finally {
        roStore.close();
      }
    };

    const promptStateDir = async (): Promise<boolean> => {
      const stateDirInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: `Local SQLite state directory [${stateDirSource}]:`,
          initialValue: stateDir,
          validate: (v) => (!(v ?? '').trim() ? 'State directory is required' : undefined),
        }),
      );
      if (stateDirInput === null) return false;
      const next = path.resolve(stateDirInput.trim());
      const changed = next !== stateDir;
      if (changed) stateDirSource = 'interactive input';
      stateDir = next;
      if (changed && mode === 'run') {
        if (resumingSavedRun) {
          runId = undefined;
          newRun = false;
          resetToUnresumedCohort();
        }
        return inspectRunStore(stateDir, true);
      }
      return true;
    };

    if (!(await inspectRunStore(stateDir, false))) return null;

    const promptStrategy = async (): Promise<boolean> => {
      const strategyChoice = await session.runPrompt(() =>
        clack.select<RunMode>({
          ...session.common,
          message: 'Execution strategy (--mode):',
          initialValue: runStrategy,
          options: [
            { value: 'blob', label: 'blob', hint: 'Pipeline unique blobs concurrently up to --count blobs' },
            { value: 'account', label: 'account', hint: 'Finish all eligible blobs per owner before starting next account' },
          ],
        }),
      );
      if (strategyChoice === null) return false;
      runStrategy = strategyChoice;
      return true;
    };

    const promptCount = async (): Promise<boolean> => {
      const countInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: `Target --count (${runStrategy === 'account' ? 'accounts' : 'unique blobs'}):`,
          initialValue: String(count),
          validate: (v) => {
            try {
              parsePositiveInt(v, count, '--count', 500_000);
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (countInput === null) return false;
      count = parsePositiveInt(countInput, count, '--count', 500_000);
      return true;
    };

    const promptRenewalEpochs = async (): Promise<boolean> => {
      const epochsInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: `Renewal epochs (--renewal-epochs, max ${MAX_WALRUS_EPOCHS}):`,
          initialValue: String(renewalEpochs),
          validate: (v) => {
            try {
              parsePositiveInt(v, renewalEpochs, '--renewal-epochs', MAX_WALRUS_EPOCHS);
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (epochsInput === null) return false;
      renewalEpochs = parsePositiveInt(epochsInput, renewalEpochs, '--renewal-epochs', MAX_WALRUS_EPOCHS);
      return true;
    };

    const promptMaxEndEpoch = async (): Promise<boolean> => {
      const maxEpochInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: 'Max end epoch cap (--max-end-epoch, leave blank for none):',
          initialValue: maxEndEpoch !== null ? String(maxEndEpoch) : '',
          placeholder: 'blank = no epoch ceiling',
          validate: (v) => {
            const trimmed = (v ?? '').trim();
            if (!trimmed) return undefined;
            try {
              parseOptionalNonNegInt(trimmed, '--max-end-epoch');
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (maxEpochInput === null) return false;
      maxEndEpoch = maxEpochInput.trim()
        ? parseOptionalNonNegInt(maxEpochInput.trim(), '--max-end-epoch')
        : null;
      return true;
    };

    const promptOwners = async (fromEditMenu = false): Promise<boolean> => {
      const ownersPromptMsg =
        ownersFile && !fromEditMenu
          ? owners.length > 0
            ? `Target owner address(es, comma-separated; leave unchanged to keep --owners-file ${ownersFile}, or edit/clear to replace):`
            : `Target owner address(es, comma-separated, blank = keep --owners-file ${ownersFile}):`
          : 'Target owner address(es, comma-separated, blank = all owners):';
      const ownersInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: ownersPromptMsg,
          initialValue: owners.join(', '),
          placeholder: '0x..., 0x... (optional)',
          validate: (v) => {
            const trimmed = (v ?? '').trim();
            if (!trimmed) return undefined;
            try {
              parseOwnerAddresses([trimmed], '--owner', 100);
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (ownersInput === null) return false;
      const trimmed = ownersInput.trim();
      const prevJoined = owners.join(', ');
      owners = trimmed ? parseOwnerAddresses([trimmed], '--owner', 100) : [];
      if (fromEditMenu || trimmed !== prevJoined) {
        ownersFile = undefined;
      }
      return true;
    };

    // 4. Cohort parameters (auto-locked when resuming a saved run so parameters always match SQLite)
    if (!resumingSavedRun) {
      if (!(await promptStrategy())) return null;
      if (!(await promptCount())) return null;
      if (!(await promptRenewalEpochs())) return null;
      if (!(await promptMaxEndEpoch())) return null;
      if (!(await promptOwners(false))) return null;
    }

    // 5. Writers (honor matched CLI --funding-alias/--funding-public-key pairs without forcing --writers-file)
    let fundingAliases = [...initial.fundingAliases];
    let fundingPublicKeys = [...initial.fundingPublicKeys];
    const hasMatchedFundingPairs = () =>
      fundingAliases.length > 0 && fundingAliases.length === fundingPublicKeys.length;
    let writersFile = initial.writersFile
      ? path.resolve(initial.writersFile)
      : !hasMatchedFundingPairs() && envDefaults.defaultTestnetWritersFile
        ? path.resolve(envDefaults.defaultTestnetWritersFile)
        : '';
    let writersSource = initial.writersFile
      ? 'CLI --writers-file'
      : hasMatchedFundingPairs()
        ? `CLI --funding-alias (${fundingAliases.length})`
        : envDefaults.defaultTestnetWritersFile
          ? 'auto-discovered testnet writers'
          : 'missing';
    const promptWriters = async (): Promise<boolean> => {
      const res = await promptWritersFileInput({
        session,
        currentPath: writersFile || undefined,
        sourceLabel: writersSource,
        label: 'Public writers JSON file',
        placeholder: './writers.public.json',
      });
      if (!res) return false;
      writersFile = res.writersFile;
      writersSource = res.source;
      fundingAliases = [];
      fundingPublicKeys = [];
      return true;
    };
    if (!hasMatchedFundingPairs() && (!writersFile || !existsSync(writersFile))) {
      if (!(await promptWriters())) return null;
    }

    // 6. Database URL (validated upfront; skip prompt if valid from .env / shell env; editable via Review -> No)
    const dbWizard = createDatabaseWizardControls({
      session,
      secrets,
      initialUrl: initialDbUrl,
      initialSource: dbSourceInitial,
      initialAllowRemote: initial.allowProduction,
      flagName: '--allow-production',
      hostLabel: 'Database host',
      networkLabel: network,
      envVarName: 'TOOLS_RENEWAL_DATABASE_URL', requireDirectLock: mode === 'run' && initial.useAdvisoryLock,
      defaultConfirmValue: network !== 'mainnet',
    });
    if (!(await dbWizard.ensureValidAndConfirmed())) return null;

    // 7. Concurrency & output
    let workers = initial.workers;
    const promptWorkers = async (): Promise<boolean> => {
      const workersInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: 'Concurrent workers (--workers, 1..64):',
          initialValue: String(workers),
          validate: (v) => {
            try {
              parsePositiveInt(v, workers, '--workers', 64);
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (workersInput === null) return false;
      workers = parsePositiveInt(workersInput, workers, '--workers', 64);
      return true;
    };
    if (!(await promptWorkers())) return null;

    let chainConcurrency = initial.chainConcurrency;
    const promptChainConcurrency = async (): Promise<boolean> => {
      const chainConcInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: 'Chain concurrency (--chain-concurrency, 1..32):',
          initialValue: String(chainConcurrency),
          validate: (v) => {
            try {
              parsePositiveInt(v, chainConcurrency, '--chain-concurrency', 32);
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (chainConcInput === null) return false;
      chainConcurrency = parsePositiveInt(
        chainConcInput,
        chainConcurrency,
        '--chain-concurrency',
        32,
      );
      return true;
    };
    if (!(await promptChainConcurrency())) return null;

    let execute = initial.execute;
    if (mode === 'run' && !execute) {
      const confirmExec = await session.runPrompt(() =>
        clack.confirm({
          ...session.common,
          message: `⚠️ Enable --execute (submit live ${network} transactions & update Postgres)?`,
          initialValue: network === 'testnet',
        }),
      );
      if (confirmExec === null) return null;
      if (!confirmExec) {
        clack.cancel('Cancelled (--execute is required for `run`; use `plan` for read-only estimation).', session.common);
        return null;
      }
      execute = true;
    }

    type PlanRunEditField =
      | 'databaseUrl'
      | 'writersFile'
      | 'stateDir'
      | 'strategy'
      | 'count'
      | 'renewalEpochs'
      | 'maxEndEpoch'
      | 'owners'
      | 'workers'
      | 'chainConcurrency';

    const getWritersDisplay = () =>
      writersFile ? writersFile : `${fundingAliases.length} CLI key(s): ${fundingAliases.join(', ')}`;
    const isLiveMainnetRun = mode === 'run' && network === 'mainnet';
    const planRunHandlers: Record<PlanRunEditField, () => Promise<boolean>> = {
      databaseUrl: dbWizard.promptDb,
      writersFile: promptWriters,
      stateDir: promptStateDir,
      strategy: promptStrategy,
      count: promptCount,
      renewalEpochs: promptRenewalEpochs,
      maxEndEpoch: promptMaxEndEpoch,
      owners: () => promptOwners(true),
      workers: promptWorkers,
      chainConcurrency: promptChainConcurrency,
    };
    const confirmed = await runReviewEditLoop<PlanRunEditField>({
      session,
      reviewTitle: `Review ${mode.toUpperCase()} Configuration`,
      getRows: () => {
        const ownersDisplay =
          owners.length > 0 && ownersFile
            ? `${owners.join(', ')} + file ${ownersFile}`
            : owners.length > 0
              ? owners.join(', ')
              : ownersFile
                ? `file: ${ownersFile}`
                : '(all eligible owners)';
        const ownersSource = resumingSavedRun
          ? 'saved run'
          : owners.length > 0
            ? 'interactive'
            : ownersFile
              ? 'CLI --owners-file'
              : 'interactive';
        const rows: string[][] = [
          ['CLI Mode', mode, 'selected'],
          ['Network', network, 'interactive'],
          ['Strategy', runStrategy, resumingSavedRun ? 'saved run' : 'interactive'],
          ['Target Count', `${count} ${runStrategy === 'account' ? 'accounts' : 'blobs'}`, resumingSavedRun ? 'saved run' : 'interactive'],
          ['Renewal Epochs', `${renewalEpochs}${maxEndEpoch !== null ? ` (maxEndEpoch <= ${maxEndEpoch})` : ''}`, resumingSavedRun ? 'saved run' : 'interactive'],
          ['Owners Filter', ownersDisplay, ownersSource],
        ];
        if (optOutFile) rows.push(['Opt-Out File', optOutFile, 'CLI --opt-out-file']);
        rows.push(
          [writersFile ? 'Writers File' : 'Writers', getWritersDisplay(), writersSource],
          ['Database Host', maskDatabaseUrl(dbWizard.databaseUrl), dbWizard.dbSource],
        );
        if (dbWizard.isNonLocal) {
          rows.push(['Allow Production', dbWizard.allowRemote ? 'YES (--allow-production)' : 'NO', dbWizard.allowRemoteSource]);
        }
        rows.push(['State Dir', stateDir, stateDirSource], ['Workers / Chain', `${workers} / ${chainConcurrency}`, 'interactive']);
        if (mode === 'run') {
          rows.push(['Run ID', runId ?? (newRun ? '(fresh --new-run)' : '(auto)'), resumingSavedRun ? 'saved run' : 'interactive']);
          rows.push(['Execute', execute ? 'YES (--execute)' : 'NO', 'confirmed']);
        }
        return rows;
      },
      confirmMessage: isLiveMainnetRun
        ? '⚠️  LIVE MAINNET RUN (--execute): submit real mainnet transactions spending SUI/WAL? (select No to edit any value or cancel)'
        : `Proceed with \`renewal ${mode}\`? (select No to edit any value, including .env values)`,
      confirmInitialValue: !isLiveMainnetRun,
      getEditOptions: () => [
        { value: 'databaseUrl', label: 'Database URL', hint: `${maskDatabaseUrl(dbWizard.databaseUrl)} [${dbWizard.dbSource}]` },
        { value: 'writersFile', label: 'Writers file', hint: `${getWritersDisplay()} [${writersSource}]` },
        { value: 'stateDir', label: 'State Dir', hint: `${stateDir} [${stateDirSource}]` },
        ...(!resumingSavedRun
          ? [
              { value: 'strategy' as const, label: 'Strategy (--mode)', hint: runStrategy },
              { value: 'count' as const, label: 'Target count', hint: String(count) },
              { value: 'renewalEpochs' as const, label: 'Renewal epochs', hint: String(renewalEpochs) },
              { value: 'maxEndEpoch' as const, label: 'Max end epoch', hint: maxEndEpoch !== null ? String(maxEndEpoch) : '(none)' },
              { value: 'owners' as const, label: 'Owners filter', hint: owners.length > 0 ? `${owners.length} owner(s)` : ownersFile ? `file: ${ownersFile}` : '(all)' },
            ]
          : []),
        { value: 'workers', label: 'Workers', hint: String(workers) },
        { value: 'chainConcurrency', label: 'Chain concurrency', hint: String(chainConcurrency) },
      ],
      onEditField: (field) => planRunHandlers[field](),
    });
    if (!confirmed) return null;
    return {
      opts: {
        ...initial,
        command: mode,
        network,
        mode: runStrategy,
        count,
        renewalEpochs,
        maxEndEpoch,
        workers,
        chainConcurrency,
        runId,
        newRun,
        execute,
        allowProduction: dbWizard.allowRemote,
        stateDir,
        stateDirOverride:
          stateDirSource === 'interactive input' ? stateDir : initial.stateDirOverride,
        writersFile: writersFile || undefined,
        fundingAliases,
        fundingPublicKeys,
        owners,
        ownersFile,
      },
      databaseUrl: dbWizard.databaseUrl,
    };
  } finally {
    session.close();
  }
}

/** Interactive wizard for `verify` mode showing only audit-relevant args. */
export async function promptInteractiveVerify(
  initial: CliOptions,
  io: InteractiveIo = {},
): Promise<{ opts: CliOptions; databaseUrl?: string } | null> {
  const env = io.env ?? process.env;
  const secrets = createSecretTracker(env);
  const session = createPromptSession(io, secrets.getTokens);

  try {
    if (!io.skipIntro) {
      clack.intro('🔍 MemWal Storage Renewal — Verify Mode', session.common);
    }
    renderModeDescriptionNote('verify', session.common);
    await session.settleStartupWarnings();

    const network = await session.runPrompt(() =>
      clack.select<'testnet' | 'mainnet'>({
        ...session.common,
        message: 'Target network:',
        initialValue: initial.network,
        options: [
          { value: 'testnet', label: 'testnet' },
          { value: 'mainnet', label: 'mainnet' },
        ],
      }),
    );
    if (network === null) return null;

    const envCopy: NodeJS.ProcessEnv = { ...env };
    const envDefaults = resolveCliEnvDefaults({
      env: envCopy,
      startDirs: io.startDirs,
      explicitEnvFiles: initial.envFiles,
      noEnvFiles: initial.noEnvFiles,
      network,
    });
    const dbFromShell = Boolean(env.TOOLS_RENEWAL_DATABASE_URL?.trim());
    const initialDbUrl = envCopy.TOOLS_RENEWAL_DATABASE_URL?.trim() || '';
    secrets.addDatabaseUrl(initialDbUrl);
    const dbSourceInitial = dbFromShell
      ? 'shell env'
      : envDefaults.loadedEnvFiles.length > 0 && initialDbUrl
        ? path.basename(envDefaults.loadedEnvFiles[0])
        : 'missing';

    // Uses default / MEMWAL_RENEWAL_STATE_DIR / --state-dir upfront; editable via Review -> No.
    let stateDir = initial.stateDirOverride
      ? resolveStateDir(initial.stateDirOverride)
      : envCopy.MEMWAL_RENEWAL_STATE_DIR?.trim()
        ? path.resolve(envCopy.MEMWAL_RENEWAL_STATE_DIR.trim())
        : resolveStateDir(initial.stateDir);
    let stateDirSource = resolveStateDirSource(stateDir, envCopy);

    let runId = initial.runId ?? '';
    let runIdSource = initial.runId ? 'CLI --run-id' : 'required';
    const hydrateLatestRunId = (dir: string): boolean => {
      const roStore = new RenewalStore(dir, { readOnly: true });
      try {
        const latest = roStore.getLatestRun(network);
        if (latest) {
          runId = latest.runId;
          runIdSource = `SQLite latest ${network} run`;
          return true;
        }
        return false;
      } finally {
        roStore.close();
      }
    };
    if (!runId) {
      hydrateLatestRunId(stateDir);
    }

    const promptRunId = async (): Promise<boolean> => {
      const runIdInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: `Run ID to verify [${runIdSource}]:`,
          initialValue: runId,
          validate: (v) => {
            try {
              validateRunId(v ?? '');
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (runIdInput === null) return false;
      const validated = validateRunId(runIdInput);
      if (validated !== runId) runIdSource = 'interactive input';
      runId = validated;
      return true;
    };

    const promptStateDir = async (): Promise<boolean> => {
      const stateDirInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: `Local SQLite state directory [${stateDirSource}]:`,
          initialValue: stateDir,
          validate: (v) => (!(v ?? '').trim() ? 'State directory is required' : undefined),
        }),
      );
      if (stateDirInput === null) return false;
      const next = path.resolve(stateDirInput.trim());
      const changed = next !== stateDir;
      if (changed) stateDirSource = 'interactive input';
      stateDir = next;
      if (changed) {
        if (runIdSource.startsWith('SQLite latest')) {
          if (!hydrateLatestRunId(stateDir)) {
            runId = '';
            runIdSource = 'required';
            return promptRunId();
          }
        } else if (runId) {
          const roStore = new RenewalStore(stateDir, { readOnly: true });
          try {
            const saved = roStore.getRun(runId);
            if (!saved) {
              const latest = roStore.getLatestRun(network);
              const latestHint = latest
                ? ` (latest ${network} run there: ${latest.runId})`
                : ` (no ${network} runs recorded there yet)`;
              clack.log.warn(`⚠️ Run ${runId} was not found in ${stateDir}${latestHint}.`, {
                ...session.common,
                spacing: 1,
              });
            } else if (saved.network !== network) {
              clack.log.warn(
                `⚠️ Run ${runId} in ${stateDir} belongs to ${saved.network}, not ${network}.`,
                { ...session.common, spacing: 1 },
              );
            }
          } finally {
            roStore.close();
          }
        }
      }
      return true;
    };

    if (!(await promptRunId())) return null;

    // Skip asking TOOLS_RENEWAL_DATABASE_URL upfront if valid from .env / shell env; editable via Review -> No.
    const dbWizard = createDatabaseWizardControls({
      session,
      secrets,
      initialUrl: initialDbUrl,
      initialSource: dbSourceInitial,
      initialAllowRemote: initial.allowProduction,
      flagName: '--allow-production',
      hostLabel: 'Database host',
      networkLabel: network,
      envVarName: 'TOOLS_RENEWAL_DATABASE_URL', requireDirectLock: false,
      defaultConfirmValue: network !== 'mainnet',
    });
    if (!(await dbWizard.ensureValidAndConfirmed())) return null;

    let verifyConcurrency = initial.verifyConcurrency;
    const promptVerifyConcurrency = async (): Promise<boolean> => {
      const verifyConcInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: 'Audit concurrency (--verify-concurrency, 1..32):',
          initialValue: String(verifyConcurrency),
          validate: (v) => {
            try {
              parsePositiveInt(v, verifyConcurrency, '--verify-concurrency', 32);
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (verifyConcInput === null) return false;
      verifyConcurrency = parsePositiveInt(
        verifyConcInput,
        verifyConcurrency,
        '--verify-concurrency',
        32,
      );
      return true;
    };
    if (!(await promptVerifyConcurrency())) return null;

    type VerifyEditField = 'databaseUrl' | 'runId' | 'stateDir' | 'verifyConcurrency';
    const verifyHandlers: Record<VerifyEditField, () => Promise<boolean>> = {
      databaseUrl: dbWizard.promptDb,
      runId: promptRunId,
      stateDir: promptStateDir,
      verifyConcurrency: promptVerifyConcurrency,
    };
    const confirmed = await runReviewEditLoop<VerifyEditField>({
      session,
      reviewTitle: 'Review VERIFY Configuration',
      getRows: () => {
        const rows: string[][] = [
          ['Network', network, 'interactive'],
          ['Run ID', runId, runIdSource],
          ['State Dir', stateDir, stateDirSource],
          ['Database Host', maskDatabaseUrl(dbWizard.databaseUrl), dbWizard.dbSource],
        ];
        if (dbWizard.isNonLocal) {
          rows.push(['Allow Production', dbWizard.allowRemote ? 'YES (--allow-production)' : 'NO', dbWizard.allowRemoteSource]);
        }
        rows.push(['Verify Concurrency', String(verifyConcurrency), 'interactive']);
        return rows;
      },
      confirmMessage: 'Proceed with verification audit? (select No to edit any value, including .env values)',
      getEditOptions: () => [
        { value: 'databaseUrl', label: 'Database URL', hint: `${maskDatabaseUrl(dbWizard.databaseUrl)} [${dbWizard.dbSource}]` },
        { value: 'runId', label: 'Run ID', hint: runId },
        { value: 'stateDir', label: 'State Dir', hint: `${stateDir} [${stateDirSource}]` },
        { value: 'verifyConcurrency', label: 'Audit concurrency', hint: String(verifyConcurrency) },
      ],
      onEditField: (field) => verifyHandlers[field](),
    });
    if (!confirmed) return null;
    return {
      opts: {
        ...initial,
        command: 'verify',
        network,
        runId,
        stateDir,
        stateDirOverride:
          stateDirSource === 'interactive input' ? stateDir : initial.stateDirOverride,
        verifyConcurrency,
        allowProduction: dbWizard.allowRemote,
      },
      databaseUrl: dbWizard.databaseUrl,
    };
  } finally {
    session.close();
  }
}

/** Interactive wizard for `status` mode showing only offline SQLite inspection args. */
export async function promptInteractiveStatus(
  initial: CliOptions,
  io: InteractiveIo = {},
): Promise<CliOptions | null> {
  const secrets = createSecretTracker(io.env ?? process.env);
  const session = createPromptSession(io, secrets.getTokens);
  try {
    if (!io.skipIntro) {
      clack.intro('📊 MemWal Storage Renewal — Status Mode', session.common);
    }
    renderModeDescriptionNote('status', session.common);
    await session.settleStartupWarnings();

    const network = await session.runPrompt(() =>
      clack.select<'testnet' | 'mainnet'>({
        ...session.common,
        message: 'Network to inspect:',
        initialValue: initial.network,
        options: [
          { value: 'testnet', label: 'testnet' },
          { value: 'mainnet', label: 'mainnet' },
        ],
      }),
    );
    if (network === null) return null;

    const stateDir = resolveStateDir(initial.stateDir);

    const runIdInput = await session.runPrompt(() =>
      clack.text({
        ...session.common,
        message: 'Run ID (leave blank for latest run):',
        initialValue: initial.runId ?? '',
        placeholder: 'blank = latest run for network',
        validate: (v) => {
          const trimmed = (v ?? '').trim();
          if (!trimmed) return undefined;
          try {
            validateRunId(trimmed);
            return undefined;
          } catch (err) {
            return cleanError(err);
          }
        },
      }),
    );
    if (runIdInput === null) return null;

    return {
      ...initial,
      command: 'status',
      network,
      stateDir,
      runId: runIdInput.trim() ? validateRunId(runIdInput) : undefined,
    };
  } finally {
    session.close();
  }
}

/** Interactive wizard for `rehearsal-seed` mode showing only synthetic testnet seeder args. */
export async function promptInteractiveRehearsalSeed(
  initial: SeedCliOptions,
  io: InteractiveIo = {},
): Promise<SeedCliOptions | null> {
  const env = io.env ?? process.env;
  const envCopy: NodeJS.ProcessEnv = { ...env };
  const envDefaults = resolveCliEnvDefaults({
    env: envCopy,
    startDirs: io.startDirs,
    explicitEnvFiles: initial.envFiles,
    noEnvFiles: initial.noEnvFiles,
    network: 'testnet',
  });
  const initialDbUrl = initial.databaseUrlOverride?.trim() || envCopy.TOOLS_RENEWAL_DATABASE_URL?.trim() || '';
  const dbSourceInitial = env.TOOLS_RENEWAL_DATABASE_URL?.trim()
    ? 'shell env'
    : envDefaults.loadedEnvFiles.length > 0 && initialDbUrl
      ? path.basename(envDefaults.loadedEnvFiles[0])
      : 'missing';

  const secrets = createSecretTracker(env);
  secrets.addDatabaseUrl(initialDbUrl);
  const session = createPromptSession(io, secrets.getTokens);

  try {
    if (!io.skipIntro) {
      clack.intro('🌱 MemWal Storage Renewal — Rehearsal Seed Mode (Testnet Only)', session.common);
    }
    renderModeDescriptionNote('rehearsal-seed', session.common);
    await session.settleStartupWarnings();

    let dryRun = initial.dryRun;
    let seedTag = initial.seedTag;
    let count = initial.count;
    let ownerCount = initial.ownerCount;
    let seedEpochs = initial.seedEpochs;
    let writersFile = initial.writersFile
      ? path.resolve(initial.writersFile)
      : envDefaults.defaultTestnetWritersFile
        ? path.resolve(envDefaults.defaultTestnetWritersFile)
        : undefined;
    let writersSource = initial.writersFile
      ? 'CLI --writers-file'
      : envDefaults.defaultTestnetWritersFile
        ? 'auto-discovered testnet writers'
        : 'missing';
    let stateDir = path.resolve(initial.stateDir);
    let stateDirSource = resolveStateDirSource(stateDir, env, resolveDefaultSeedStateDir(), false);
    let truncateExisting = initial.truncateExisting;
    let workers = initial.workers;
    let chainConcurrency = initial.chainConcurrency;
    const dbWizard = createDatabaseWizardControls({
      session,
      secrets,
      initialUrl: initialDbUrl,
      initialSource: dbSourceInitial,
      initialAllowRemote: initial.allowRehearsalDb,
      flagName: '--allow-rehearsal-db',
      hostLabel: 'Rehearsal DB host',
      networkLabel: 'rehearsal testnet',
      envVarName: 'TOOLS_RENEWAL_DATABASE_URL', requireDirectLock: false,
      defaultConfirmValue: true,
    });

    const promptDryRun = async (): Promise<boolean> => {
      const choice = await session.runPrompt(() =>
        clack.select<boolean>({
          ...session.common,
          message: 'Seeding action:',
          initialValue: dryRun,
          options: [
            { value: false, label: 'Live testnet seed', hint: 'Mint synthetic testnet Walrus Blobs + upsert vector_entries' },
            { value: true, label: 'Dry run (--dry-run)', hint: 'Print synthetic cohort distribution without touching chain or DB' },
          ],
        }),
      );
      if (choice === null) return false;
      dryRun = choice;
      return true;
    };

    const promptSeedTag = async (): Promise<boolean> => {
      const seedTagInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: 'Cohort --seed-tag ([A-Za-z0-9-]):',
          initialValue: seedTag,
          validate: (v) =>
            !/^[A-Za-z0-9-]{1,40}$/.test((v ?? '').trim())
              ? '--seed-tag must match /^[A-Za-z0-9-]{1,40}$/'
              : undefined,
        }),
      );
      if (seedTagInput === null) return false;
      seedTag = seedTagInput.trim();
      return true;
    };

    const promptCount = async (): Promise<boolean> => {
      const countInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: 'Synthetic memories --count (1..100000):',
          initialValue: String(count),
          validate: (v) => {
            try {
              parsePositiveInt(v, count, '--count', 100_000);
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (countInput === null) return false;
      count = parsePositiveInt(countInput, count, '--count', 100_000);
      return true;
    };

    const promptOwnerCount = async (): Promise<boolean> => {
      const ownerCountInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: 'Synthetic owners --owner-count (1..5000):',
          initialValue: String(ownerCount),
          validate: (v) => {
            try {
              parsePositiveInt(v, ownerCount, '--owner-count', 5_000);
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (ownerCountInput === null) return false;
      ownerCount = parsePositiveInt(ownerCountInput, ownerCount, '--owner-count', 5_000);
      return true;
    };

    const promptSeedEpochs = async (): Promise<boolean> => {
      const seedEpochsInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: `Initial testnet lease epochs (--seed-epochs, 1..${MAX_WALRUS_EPOCHS}):`,
          initialValue: String(seedEpochs),
          validate: (v) => {
            try {
              parsePositiveInt(v, seedEpochs, '--seed-epochs', MAX_WALRUS_EPOCHS);
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (seedEpochsInput === null) return false;
      seedEpochs = parsePositiveInt(seedEpochsInput, seedEpochs, '--seed-epochs', MAX_WALRUS_EPOCHS);
      return true;
    };

    const promptWriters = async (): Promise<boolean> => {
      const res = await promptWritersFileInput({
        session,
        currentPath: writersFile,
        sourceLabel: writersSource,
        label: 'Testnet writers JSON file',
        placeholder: '.local/renewal/writers.testnet.json',
      });
      if (!res) return false;
      writersFile = res.writersFile;
      writersSource = res.source;
      return true;
    };

    const promptStateDir = async (): Promise<boolean> => {
      const stateDirInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: `Seed SQLite state directory (--state-dir) [${stateDirSource}]:`,
          initialValue: stateDir,
          validate: (v) => (!(v ?? '').trim() ? 'State directory is required' : undefined),
        }),
      );
      if (stateDirInput === null) return false;
      const next = path.resolve(stateDirInput.trim());
      if (next !== stateDir) stateDirSource = 'interactive input';
      stateDir = next;
      return true;
    };

    const promptTruncate = async (): Promise<boolean> => {
      const truncChoice = await session.runPrompt(() =>
        clack.confirm({
          ...session.common,
          message: `Truncate existing ^rehearsal-${seedTag}-[0-9]+$ rows first (--truncate-existing)?`,
          initialValue: truncateExisting,
        }),
      );
      if (truncChoice === null) return false;
      truncateExisting = truncChoice;
      return true;
    };

    const promptWorkers = async (): Promise<boolean> => {
      const workersInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: 'Seeding workers (--workers, 1..64):',
          initialValue: String(workers),
          validate: (v) => {
            try {
              parsePositiveInt(v, workers, '--workers', 64);
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (workersInput === null) return false;
      workers = parsePositiveInt(workersInput, workers, '--workers', 64);
      return true;
    };

    const promptChainConc = async (): Promise<boolean> => {
      const concInput = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: 'Chain concurrency (--chain-concurrency, 1..32):',
          initialValue: String(chainConcurrency),
          validate: (v) => {
            try {
              parsePositiveInt(v, chainConcurrency, '--chain-concurrency', 32);
              return undefined;
            } catch (err) {
              return cleanError(err);
            }
          },
        }),
      );
      if (concInput === null) return false;
      chainConcurrency = parsePositiveInt(concInput, chainConcurrency, '--chain-concurrency', 32);
      return true;
    };

    const ensureLiveDefaults = async (): Promise<boolean> => {
      if (!writersFile || !existsSync(writersFile)) {
        if (!(await promptWriters())) return false;
      }
      return dbWizard.ensureValidAndConfirmed();
    };

    // Initial pass: ask cohort shape; skip .env TOOLS_RENEWAL_DATABASE_URL & auto-discovered writersFile upfront.
    if (!(await promptDryRun())) return null;
    if (!(await promptSeedTag())) return null;
    if (!(await promptCount())) return null;
    if (!(await promptOwnerCount())) return null;
    if (!(await promptSeedEpochs())) return null;

    if (!dryRun) {
      if (!(await ensureLiveDefaults())) return null;
      if (!(await promptTruncate())) return null;
      if (!(await promptWorkers())) return null;
      if (!(await promptChainConc())) return null;
    }

    type SeedEditField =
      | 'dryRun'
      | 'seedTag'
      | 'count'
      | 'ownerCount'
      | 'seedEpochs'
      | 'writersFile'
      | 'databaseUrl'
      | 'stateDir'
      | 'truncateExisting'
      | 'workers'
      | 'chainConcurrency';

    const seedHandlers: Record<SeedEditField, () => Promise<boolean>> = {
      dryRun: async () => {
        const prev = dryRun;
        if (!(await promptDryRun())) return false;
        return prev && !dryRun ? ensureLiveDefaults() : true;
      },
      seedTag: promptSeedTag,
      count: promptCount,
      ownerCount: promptOwnerCount,
      seedEpochs: promptSeedEpochs,
      writersFile: promptWriters,
      databaseUrl: dbWizard.promptDb,
      stateDir: promptStateDir,
      truncateExisting: promptTruncate,
      workers: promptWorkers,
      chainConcurrency: promptChainConc,
    };
    const confirmed = await runReviewEditLoop<SeedEditField>({
      session,
      reviewTitle: 'Review REHEARSAL-SEED Configuration',
      getRows: () => {
        const rows: string[][] = [
          ['Action', dryRun ? 'Dry run (no chain/DB writes)' : 'Live testnet seed', 'interactive'],
          ['Seed Tag', seedTag, 'interactive'],
          ['Count / Owners', `${count} memories across ${ownerCount} synthetic owners`, 'interactive'],
          ['Seed Epochs', String(seedEpochs), 'interactive'],
        ];
        if (!dryRun) {
          rows.push(['Writers File', writersFile ?? '(missing)', writersSource]);
          rows.push(['Database Host', dbWizard.databaseUrl ? maskDatabaseUrl(dbWizard.databaseUrl) : '(missing)', dbWizard.dbSource]);
          if (dbWizard.isNonLocal) {
            rows.push(['Allow Rehearsal DB', dbWizard.allowRemote ? 'YES (--allow-rehearsal-db)' : 'NO', dbWizard.allowRemoteSource]);
          }
          rows.push(['State Dir', stateDir, stateDirSource], ['Truncate Existing', truncateExisting ? 'YES' : 'NO', 'interactive'], ['Workers / Chain', `${workers} / ${chainConcurrency}`, 'interactive']);
        }
        return rows;
      },
      confirmMessage: 'Proceed with rehearsal seed? (select No to edit any value, including .env values)',
      getEditOptions: () => [
        { value: 'dryRun', label: 'Action', hint: dryRun ? 'dry-run' : 'live testnet seed' },
        { value: 'seedTag', label: 'Seed tag', hint: seedTag },
        { value: 'count', label: 'Count', hint: String(count) },
        { value: 'ownerCount', label: 'Owner count', hint: String(ownerCount) },
        { value: 'seedEpochs', label: 'Seed epochs', hint: String(seedEpochs) },
        ...(!dryRun
          ? [
              { value: 'writersFile' as const, label: 'Writers file', hint: `${writersFile ?? '(missing)'} [${writersSource}]` },
              { value: 'databaseUrl' as const, label: 'Database URL', hint: `${dbWizard.databaseUrl ? maskDatabaseUrl(dbWizard.databaseUrl) : '(missing)'} [${dbWizard.dbSource}]` },
              { value: 'stateDir' as const, label: 'State Dir', hint: `${stateDir} [${stateDirSource}]` },
              { value: 'truncateExisting' as const, label: 'Truncate existing', hint: truncateExisting ? 'YES' : 'NO' },
              { value: 'workers' as const, label: 'Workers', hint: String(workers) },
              { value: 'chainConcurrency' as const, label: 'Chain concurrency', hint: String(chainConcurrency) },
            ]
          : []),
      ],
      onEditField: (field) => seedHandlers[field](),
    });
    if (!confirmed) return null;
    return {
      ...initial,
      dryRun,
      seedTag,
      count,
      ownerCount,
      seedEpochs,
      writersFile,
      stateDir,
      allowRehearsalDb: dbWizard.allowRemote,
      truncateExisting,
      workers,
      chainConcurrency,
      databaseUrlOverride: dbWizard.databaseUrl || undefined,
    };
  } finally {
    session.close();
  }
}
