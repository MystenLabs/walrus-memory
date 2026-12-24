import type { Readable, Writable } from 'node:stream';
import * as clack from '@clack/prompts';
import type { CliModeSpec } from './cli.js';
import { renderTable, wrapDisplayText } from './format.js';
import {
  createDatabaseWizardControls,
  promptDatabaseUrlInput,
  validateInteractiveDatabaseUrl,
  type DatabaseWizardControls,
  type DatabaseWizardControlsParams,
  type PromptDatabaseUrlInputParams,
} from './prompts-db.js';
import { scrubCredentials } from './scrub.js';
import { attachStderrInterceptor } from './terminal.js';

export {
  createDatabaseWizardControls,
  promptDatabaseUrlInput,
  validateInteractiveDatabaseUrl,
  type DatabaseWizardControls,
  type DatabaseWizardControlsParams,
  type PromptDatabaseUrlInputParams,
};

export interface InteractiveIo {
  input?: Readable;
  output?: Writable;
  interceptStderr?: boolean;
  skipIntro?: boolean;
  env?: NodeJS.ProcessEnv;
  startDirs?: string[];
}

export interface PromptSession {
  readonly common: { input?: Readable; output?: Writable };
  runPrompt<T>(fn: () => Promise<T>): Promise<Exclude<T, symbol> | null>;
  settleStartupWarnings(): Promise<void>;
  close(): void;
}

function unwrapPrompt<T>(value: T, io: { output?: Writable }): Exclude<T, symbol> | null {
  if (clack.isCancel(value)) {
    clack.cancel('Cancelled by user.', io);
    return null;
  }
  return value as Exclude<T, symbol>;
}

export function createPromptSession(
  io: InteractiveIo,
  getSecretTokens: () => string[],
): PromptSession {
  if (!io.input && !process.stdin.isTTY) {
    throw new Error(
      'Interactive mode requires a TTY stdin (pass --ci or explicit flags for non-interactive runs)',
    );
  }
  const common = {
    ...(io.input ? { input: io.input } : {}),
    ...(io.output ? { output: io.output } : {}),
  };
  const bufferedStderr: Array<{ kind: 'warning' | 'error'; line: string }> = [];
  let promptActive = false;

  const emitCaptured = (entry: { kind: 'warning' | 'error'; line: string }) => {
    const clean = scrubCredentials(entry.line, getSecretTokens());
    if (!clean) return;
    if (entry.kind === 'warning') {
      clack.log.warn(`⚠️ Warning: ${clean}`, { ...common, spacing: 1 });
    } else {
      clack.log.error(`❌ Error: ${clean}`, { ...common, spacing: 1 });
    }
  };
  const flushBufferedStderr = () => {
    while (bufferedStderr.length > 0) {
      emitCaptured(bufferedStderr.shift()!);
    }
  };

  const shouldInterceptStderr = io.interceptStderr ?? !io.output;
  const detachStderr = shouldInterceptStderr
    ? attachStderrInterceptor((kind, line) => {
        if (promptActive) bufferedStderr.push({ kind, line });
        else emitCaptured({ kind, line });
      })
    : null;

  const runPrompt = async <T>(fn: () => Promise<T>): Promise<Exclude<T, symbol> | null> => {
    flushBufferedStderr();
    promptActive = true;
    let raw: T;
    try {
      raw = await fn();
    } finally {
      promptActive = false;
    }
    const value = unwrapPrompt(raw, common);
    flushBufferedStderr();
    return value;
  };

  const settleStartupWarnings = async () => {
    if (shouldInterceptStderr) {
      await new Promise<void>((resolve) => setImmediate(resolve));
      flushBufferedStderr();
    }
  };

  const close = () => {
    promptActive = false;
    detachStderr?.();
    flushBufferedStderr();
  };

  return { common, runPrompt, settleStartupWarnings, close };
}

/** Print a wrapped overview note of what the selected CLI mode does before prompting its args. */
export function renderModeDescriptionNote<M extends string>(
  spec: Pick<CliModeSpec<M>, 'emoji' | 'title' | 'description'>,
  common: { output?: Writable } = {},
): void {
  const cols =
    (common.output as { columns?: number } | undefined)?.columns ??
    (common.output ? 80 : process.stdout.columns || 80);
  const wrapWidth = Math.min(104, Math.max(40, cols - 10));
  clack.note(wrapDisplayText(spec.description, wrapWidth), `${spec.emoji} About ${spec.title}`, common);
}

export interface ReviewEditOption<F extends string> {
  value: F;
  label: string;
  hint?: string;
}

export interface ReviewEditLoopParams<F extends string> {
  session: PromptSession;
  reviewTitle: string;
  headers?: string[];
  getRows: () => string[][];
  confirmMessage: string | (() => string);
  confirmInitialValue?: boolean | (() => boolean);
  getEditOptions: () => ReviewEditOption<F>[];
  onEditField: (field: F) => Promise<boolean>;
  editPromptMessage?: string;
  cancelLabel?: string;
  cancelHint?: string;
  maxTableWidth?: number;
}

const CANCEL_SENTINEL = '__review_cancel__' as const;

/** Run a reusable Review Table -> Confirm -> Edit Field interactive wizard loop. */
export async function runReviewEditLoop<F extends string>(
  params: ReviewEditLoopParams<F>,
): Promise<boolean> {
  const { session } = params;
  while (true) {
    clack.log.message(
      renderTable(
        params.reviewTitle,
        params.headers ?? ['Parameter', 'Value', 'Source'],
        params.getRows(),
        params.maxTableWidth,
      ),
      { ...session.common, spacing: 1 },
    );
    const message =
      typeof params.confirmMessage === 'function' ? params.confirmMessage() : params.confirmMessage;
    const initialValue =
      typeof params.confirmInitialValue === 'function'
        ? params.confirmInitialValue()
        : (params.confirmInitialValue ?? true);
    const proceed = await session.runPrompt(() =>
      clack.confirm({ ...session.common, message, initialValue }),
    );
    if (proceed === null) return false;
    if (proceed) return true;

    const options: Array<{ value: string; label: string; hint?: string }> = [
      ...params.getEditOptions(),
      {
        value: CANCEL_SENTINEL,
        label: params.cancelLabel ?? 'Cancel run',
        hint: params.cancelHint ?? 'Exit without running',
      },
    ];
    const selected = await session.runPrompt(() =>
      clack.select<string>({
        ...session.common,
        message: params.editPromptMessage ?? 'Which parameter would you like to edit?',
        options,
      }),
    );
    if (selected === null) return false;
    if (selected === CANCEL_SENTINEL) {
      clack.cancel('Cancelled by user.', session.common);
      return false;
    }
    const ok = await params.onEditField(selected as F);
    if (!ok) return false;
  }
}
