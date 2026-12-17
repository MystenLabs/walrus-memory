import * as clack from '@clack/prompts';
import {
  assertDatabaseHostAllowed,
  isLocalDatabaseHost,
  resolveEffectiveDatabaseHosts,
} from './network.js';
import { cleanError } from './retry.js';
import { maskDatabaseUrl, type SecretTracker } from './scrub.js';
import type { PromptSession } from './prompts.js';

export function validateInteractiveDatabaseUrl(
  rawUrl: string,
  options: { requireDirectLock: boolean; env?: NodeJS.ProcessEnv; envVarName?: string },
): string | undefined {
  const envVarName = options.envVarName ?? 'DATABASE_URL';
  const trimmed = rawUrl.trim();
  if (!trimmed) return `${envVarName} is required`;
  try {
    const resolved = resolveEffectiveDatabaseHosts(trimmed, options.env);
    if (resolved.urlHostEmpty && !options.env?.PGHOST?.trim()) {
      return `${envVarName} must include a hostname`;
    }
    assertDatabaseHostAllowed(trimmed, true, options.requireDirectLock, '--allow-production', options.env);
    return undefined;
  } catch (err) {
    return cleanError(err);
  }
}

function isNonLocalDb(rawUrl: string, env?: NodeJS.ProcessEnv): boolean {
  try {
    const { hosts } = resolveEffectiveDatabaseHosts(rawUrl, env);
    return hosts.some((h) => !isLocalDatabaseHost(h));
  } catch {
    return true;
  }
}

export interface PromptDatabaseUrlInputParams {
  session: PromptSession;
  sourceLabel: string;
  networkLabel: string;
  requireDirectLock: boolean;
  env?: NodeJS.ProcessEnv;
  envVarName?: string;
  onUpdate: (url: string) => void;
}

export async function promptDatabaseUrlInput(
  params: PromptDatabaseUrlInputParams,
): Promise<{ databaseUrl: string; source: string } | null> {
  const { session, sourceLabel, networkLabel, requireDirectLock, env, onUpdate } = params;
  const envVarName = params.envVarName ?? 'DATABASE_URL';
  const entered = await session.runPrompt(() =>
    clack.password({
      ...session.common,
      message: `Enter direct ${networkLabel} Postgres ${envVarName} [${sourceLabel}]:`,
      validate: (val) => validateInteractiveDatabaseUrl(val ?? '', { requireDirectLock, env, envVarName }),
    }),
  );
  if (entered === null) return null;
  const url = entered.trim();
  onUpdate(url);
  return { databaseUrl: url, source: 'interactive input' };
}

export interface DatabaseWizardControlsParams {
  session: PromptSession;
  secrets: Pick<SecretTracker, 'addDatabaseUrl' | 'scrub'>;
  initialUrl: string;
  initialSource: string;
  initialAllowRemote: boolean;
  flagName?: string;
  hostLabel?: string;
  networkLabel: string;
  requireDirectLock: boolean;
  defaultConfirmValue: boolean;
  env?: NodeJS.ProcessEnv;
  envVarName?: string;
}

export interface DatabaseWizardControls {
  readonly databaseUrl: string;
  readonly dbSource: string;
  readonly allowRemote: boolean;
  readonly allowRemoteSource: string;
  readonly isNonLocal: boolean;
  promptDb(): Promise<boolean>;
  ensureValidAndConfirmed(): Promise<boolean>;
}

export function createDatabaseWizardControls(
  params: DatabaseWizardControlsParams,
): DatabaseWizardControls {
  const { session, secrets, networkLabel, requireDirectLock, defaultConfirmValue, env } = params;
  const envVarName = params.envVarName ?? 'DATABASE_URL';
  const flagName = params.flagName ?? '--allow-production';
  const hostLabel = params.hostLabel ?? 'Database host';
  let databaseUrl = params.initialUrl;
  let dbSource = params.initialSource;
  let allowRemote = params.initialAllowRemote;
  let allowRemoteSource = params.initialAllowRemote ? `CLI ${flagName}` : 'not needed';

  const confirmRemoteHost = async (forceReconfirm: boolean): Promise<boolean> => {
    if (!isNonLocalDb(databaseUrl, env)) {
      allowRemote = false;
      allowRemoteSource = 'localhost';
      return true;
    }
    if (forceReconfirm) allowRemote = false;
    if (allowRemote) return true;
    const allow = await session.runPrompt(() =>
      clack.confirm({
        ...session.common,
        message: `⚠️  ${hostLabel} ${maskDatabaseUrl(databaseUrl)} is non-localhost. Enable ${flagName}?`,
        initialValue: defaultConfirmValue,
      }),
    );
    if (allow === null) return false;
    if (allow) {
      allowRemote = true;
      allowRemoteSource = 'confirmed';
      return true;
    }
    const nextAction = await session.runPrompt(() =>
      clack.select<'reenter' | 'cancel'>({
        ...session.common,
        message: `${flagName} is required for non-localhost host ${maskDatabaseUrl(databaseUrl)}. What next?`,
        initialValue: 'reenter',
        options: [
          {
            value: 'reenter',
            label: `Enter a different ${envVarName}`,
            hint: 'Switch to localhost or another database URL',
          },
          {
            value: 'cancel',
            label: 'Cancel',
            hint: `Exit without enabling ${flagName}`,
          },
        ],
      }),
    );
    if (nextAction === null) return false;
    if (nextAction === 'cancel') {
      clack.cancel(`Cancelled (${flagName} is required for non-localhost databases).`, session.common);
      return false;
    }
    return promptDb();
  };

  const promptDb = async (): Promise<boolean> => {
    const res = await promptDatabaseUrlInput({
      session,
      sourceLabel: dbSource,
      networkLabel,
      requireDirectLock,
      env,
      envVarName,
      onUpdate: (url) => secrets.addDatabaseUrl(url),
    });
    if (!res) return false;
    databaseUrl = res.databaseUrl;
    dbSource = res.source;
    return confirmRemoteHost(true);
  };

  const ensureValidAndConfirmed = async (): Promise<boolean> => {
    if (databaseUrl) {
      const err = validateInteractiveDatabaseUrl(databaseUrl, { requireDirectLock, env, envVarName });
      if (err) {
        clack.log.warn(`⚠️ Invalid ${envVarName} from ${dbSource}: ${secrets.scrub(err)}`, {
          ...session.common,
          spacing: 1,
        });
        databaseUrl = '';
        dbSource = 'invalid env';
      }
    }
    if (!databaseUrl) return promptDb();
    return confirmRemoteHost(false);
  };

  return {
    get databaseUrl() { return databaseUrl; },
    get dbSource() { return dbSource; },
    get allowRemote() { return allowRemote; },
    get allowRemoteSource() { return allowRemoteSource; },
    get isNonLocal() { return Boolean(databaseUrl) && isNonLocalDb(databaseUrl, env); },
    promptDb,
    ensureValidAndConfirmed,
  };
}
