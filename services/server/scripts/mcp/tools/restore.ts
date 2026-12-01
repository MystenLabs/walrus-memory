import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { MemWalSession } from "../auth.js";
import { TOOL_METADATA } from "./annotations.js";
import {
    formatNamespaceSuggestionHint,
    tryListNamespaces,
    type NamespaceEntry,
} from "./namespaces.js";
import { wrapTool } from "./util.js";

const RESTORE_INPUT = {
    namespace: z
        .string()
        .min(1)
        .describe("Namespace bucket to restore. Server re-indexes every blob in this namespace."),
    limit: z
        .number()
        .int()
        .min(1)
        .max(100)
        .default(10)
        .describe("Max number of memories to re-index (1-100)."),
} as const;

/** Sidecar `/walrus/query-blobs` cap is `min(limit*5, 100)`; raising `limit` expands it only while `limit < 20`. */
const SIDECAR_CAP_SATURATES_AT_LIMIT = 20;

export const MEMWAL_RESTORE_DESCRIPTION =
    "Recovery tool. Re-index a namespace from Walrus blobs back into the relayer's search index. Use it when memwal_recall unexpectedly returns nothing even though facts were saved before (for example on a new machine, a fresh relayer, or after switching servers). Returns restored/skipped/failed/total plus truncated and source_capped; it does not return memory texts. truncated=true means this call's result is incomplete: follow the reply's hint. Raise limit only when source_capped=true and limit < 20. source_capped=true with truncated=false means blobs past the owner-wide candidate cap were not visible, and retrying cannot reach them. Call memwal_recall afterwards to query the rebuilt index.";

/**
 * memwal_restore — re-index a namespace by re-downloading every blob from
 * Walrus, SEAL-decrypting, and re-embedding into the relayer's vector store.
 *
 * Use when: the user's local search index is empty / corrupted, or when
 * switching servers. After restore, `memwal_recall` returns fresh results.
 * The tool returns counts and the API's truncation signal; it does NOT
 * stream back the decrypted memory texts.
 */
export function formatRestoreResult(
    result: {
        namespace: string;
        total: number;
        restored: number;
        skipped: number;
        failed?: number;
        truncated?: boolean;
        source_capped?: boolean;
    },
    limit = 10,
    namespaces?: readonly NamespaceEntry[],
): string {
    const truncated = result.truncated === true;
    const sourceCapped = result.source_capped === true;
    const failed = result.failed ?? 0;
    const isEmpty =
        !truncated &&
        result.total === 0 &&
        result.restored === 0 &&
        result.skipped === 0 &&
        failed === 0;
    // WALM-480: truncated + no success + uncounted blobs → transients
    // (download/embed blip). Raising limit does not fix that; retry does.
    const transientPage =
        truncated &&
        result.restored === 0 &&
        result.skipped + failed < result.total;
    const suggestionHint =
        isEmpty && namespaces
            ? formatNamespaceSuggestionHint(result.namespace, namespaces)
            : "";
    const cappedNote =
        " Blobs past the owner-wide candidate cap aren't visible to restore, so the namespace may hold more than total.";
    const emptyLine = isEmpty
        ? `\n  This restore query discovered 0 matching blobs in namespace "${result.namespace}".${suggestionHint ? ` ${suggestionHint}` : ""}${sourceCapped ? cappedNote : ""}`
        : "";

    let hint: string;
    if (transientPage) {
        // Row 1: retry the same limit.
        hint = "\n  ⚠️ This page did not restore (download/embed blip) — retry the same limit.";
    } else if (truncated && sourceCapped && limit < SIDECAR_CAP_SATURATES_AT_LIMIT) {
        // Row 2: raise limit so the candidate fetch can still grow.
        hint =
            "\n  ⚠️ Candidate fetch was capped — raise limit to 20 or more (full 100-candidate fetch), then call again.";
    } else if (truncated) {
        // Row 3: page slice (and optionally still capped).
        hint = sourceCapped
            ? `\n  ⚠️ More blobs remain on this page — call again; restored blobs are skipped next time.${cappedNote}`
            : "\n  ⚠️ More blobs remain to restore — call again; restored blobs are skipped next time.";
    } else if (sourceCapped) {
        // Row 4: AC3 — do not retry; cap hid blobs.
        hint = `${emptyLine}\n  source_capped=true — do not retry.${cappedNote}`;
    } else {
        // Row 5: page finished; fetch was complete.
        hint = emptyLine;
    }

    return (
        `${truncated ? "Restore partially complete" : "Restore page finished"} for namespace "${result.namespace}":\n` +
        `  total=${result.total}  restored=${result.restored}  skipped=${result.skipped}  failed=${failed}  truncated=${truncated}  source_capped=${sourceCapped}` +
        hint
    );
}

export function registerRestoreTool(
    server: McpServer,
    session: MemWalSession
): void {
    server.registerTool(
        "memwal_restore",
        {
            ...TOOL_METADATA.memwal_restore,
            description: MEMWAL_RESTORE_DESCRIPTION,
            inputSchema: RESTORE_INPUT,
        },
        wrapTool<{ namespace: string; limit: number }>(session, "memwal_restore", async ({ namespace, limit }) => {
            const result = await session.memwal.restore(namespace, limit);
            const isEmpty =
                result.truncated !== true &&
                result.total === 0 &&
                result.restored === 0 &&
                result.skipped === 0 &&
                (result.failed ?? 0) === 0;
            const discovery = isEmpty
                ? await tryListNamespaces(session, namespace, 50)
                : null;
            return {
                content: [
                    {
                        type: "text",
                        text: formatRestoreResult(
                            result,
                            limit,
                            discovery?.namespaces ?? undefined,
                        ),
                    },
                ],
            };
        })
    );
}
