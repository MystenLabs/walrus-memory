import * as clack from '@clack/prompts';
import {
  createPromptSession,
  renderModeDescriptionNote,
  runReviewEditLoop,
  type InteractiveIo,
  type PromptSession,
} from '@memwal/tools-shared/prompts';
import {
  EMIT_SQL_KINDS,
  REPLAY_MODE_SPECS,
  type ParsedReplayArgs,
} from './cli-modes.js';
import { assertSafeTag } from './sql-validate.js';
import type { EmitSqlKind } from './types.js';

export function validateTagInput(val: string | undefined): string | undefined {
  try {
    assertSafeTag((val ?? '').trim());
    return undefined;
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
}

export async function promptTag(session: PromptSession, current: string): Promise<string | null> {
  const raw = await session.runPrompt(() =>
    clack.text({ ...session.common, message: 'Replay tag:', initialValue: current, validate: validateTagInput }),
  );
  return raw === null ? null : raw.trim();
}

export async function promptEmitSqlWizard(
  initial: ParsedReplayArgs,
  io: InteractiveIo,
): Promise<ParsedReplayArgs | null> {
  const session = createPromptSession(io, () => []);
  try {
    await session.settleStartupWarnings();
    renderModeDescriptionNote(REPLAY_MODE_SPECS['emit-sql'], session.common);
    let emitKind: EmitSqlKind = initial.emitKind;
    let dryRun = initial.dryRun;
    let tag = initial.tag;
    let ids = [...initial.ids];

    const pickKind = async (): Promise<boolean> => {
      const picked = await session.runPrompt(() =>
        clack.select<EmitSqlKind>({
          ...session.common,
          message: 'Which SQL query should be generated?',
          initialValue: emitKind,
          options: EMIT_SQL_KINDS.map((k) => ({ value: k, label: k })),
        }),
      );
      if (picked === null) return false;
      emitKind = picked;
      return true;
    };
    const promptIds = async (): Promise<boolean> => {
      const raw = await session.runPrompt(() =>
        clack.text({
          ...session.common,
          message: 'Comma-separated remember_job_id values:',
          initialValue: ids.join(','),
          validate: (val) => ((val ?? '').trim() ? undefined : 'At least one remember_job_id is required'),
        }),
      );
      if (raw === null) return false;
      ids = raw.split(',').map((s) => s.trim()).filter(Boolean);
      return true;
    };

    if (!(await pickKind())) return null;
    if (emitKind === 'batch') {
      const dr = await session.runPrompt(() =>
        clack.confirm({ ...session.common, message: 'Emit read-only --dry-run preview SQL?', initialValue: true }),
      );
      if (dr === null) return null;
      dryRun = dr;
    }
    if ((emitKind === 'batch' || emitKind === 'verify') && ids.length === 0) {
      if (!(await promptIds())) return null;
    }

    const confirmed = await runReviewEditLoop<'kind' | 'dryRun' | 'tag' | 'ids'>({
      session,
      reviewTitle: 'Review SQL Emission Options',
      getRows: () => [
        ['SQL kind', emitKind, 'selected'],
        ['Tag', tag, 'configured'],
        ['Dry-run SQL', String(dryRun), emitKind === 'batch' ? 'selected' : 'n/a'],
        ['IDs count', String(ids.length), ids.length > 0 ? 'configured' : 'none'],
      ],
      confirmMessage: 'Emit SQL with these settings?',
      getEditOptions: () => [
        { value: 'kind', label: 'SQL kind', hint: emitKind },
        { value: 'dryRun', label: 'Dry-run toggle', hint: String(dryRun) },
        { value: 'tag', label: 'Replay tag', hint: tag },
        { value: 'ids', label: 'Job IDs', hint: `${ids.length} ID(s)` },
      ],
      onEditField: async (field) => {
        if (field === 'kind') return pickKind();
        if (field === 'ids') return promptIds();
        if (field === 'dryRun') {
          const val = await session.runPrompt(() =>
            clack.confirm({ ...session.common, message: 'Emit dry-run preview SQL?', initialValue: dryRun }),
          );
          if (val === null) return false;
          dryRun = val;
          return true;
        }
        const nextTag = await promptTag(session, tag);
        if (nextTag === null) return false;
        tag = nextTag;
        return true;
      },
    });
    return confirmed ? { ...initial, mode: 'emit-sql', emitKind, dryRun, tag, ids } : null;
  } finally {
    session.close();
  }
}
