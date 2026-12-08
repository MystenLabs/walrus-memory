import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';

export interface McpToolCallResult {
  isError: boolean;
  text: string;
}

export interface McpSession {
  callTool: (name: string, args: Record<string, unknown>) => Promise<McpToolCallResult>;
  close: () => Promise<void>;
}

const BLOB_ID_RE = /\bblob_id=([A-Za-z0-9_-]+)/;
const JOB_ID_RE = /\bjob_id=([0-9a-f-]+)/i;
const STILL_UPLOADING_RE = /STILL UPLOADING/i;

function extractToolText(result: Record<string, unknown>): string {
  const content = result.content;
  if (!Array.isArray(content)) return '';
  return content
    .map((block: any) => (block && typeof block.text === 'string' ? block.text : ''))
    .filter(Boolean)
    .join('\n');
}

/** Drive the live relayer Streamable HTTP MCP endpoint (`POST /api/mcp`) via `@modelcontextprotocol/sdk`. */
export async function openMcpSession(
  serverUrl: string,
  seedHex: string,
  accountId: string,
): Promise<McpSession> {
  const endpoint = new URL(`${serverUrl.replace(/\/+$/, '')}/api/mcp`);
  const transport = new StreamableHTTPClientTransport(endpoint, {
    requestInit: {
      headers: {
        authorization: `Bearer ${seedHex}`,
        'x-memwal-account-id': accountId,
        'x-memwal-client': 'renewal-e2e',
      },
    },
  });
  const client = new Client({ name: 'renewal-e2e', version: '1.0.0' });
  await client.connect(transport);

  return {
    callTool: async (name, args) => {
      const result = await client.callTool({ name, arguments: args });
      return {
        isError: result.isError === true,
        text: extractToolText(result),
      };
    },
    close: async () => {
      await transport.terminateSession().catch(() => {});
      await client.close().catch(() => {});
    },
  };
}

/**
 * Submit a `memwal_remember` tool call and verify durable completion (`blob_id=`).
 * Supports both inline completion (`blob_id=` in the initial reply) and asynchronous
 * jobs (`job_id=` settled via polling `memwal_remember_status` until `blob_id=` lands).
 * Never treats `STILL UPLOADING` as success.
 */
export async function rememberViaMcpAndWait(
  session: Pick<McpSession, 'callTool'>,
  params: {
    namespace: string;
    text: string;
    timeoutMs?: number;
    pollWaitMs?: number;
    pollDelayMs?: number;
  },
): Promise<{ blobId: string; jobId: string | null }> {
  const initial = await session.callTool('memwal_remember', {
    namespace: params.namespace,
    text: params.text,
  });
  assert.equal(initial.isError, false, `MCP remember failed: ${initial.text}`);

  const inlineBlob = BLOB_ID_RE.exec(initial.text)?.[1];
  if (inlineBlob) {
    return { blobId: inlineBlob, jobId: JOB_ID_RE.exec(initial.text)?.[1] ?? null };
  }

  const jobId = JOB_ID_RE.exec(initial.text)?.[1];
  assert.ok(jobId, `MCP remember returned neither blob_id nor job_id: ${initial.text}`);

  const timeoutMs = params.timeoutMs ?? 120_000;
  const pollWaitMs = params.pollWaitMs ?? 30_000;
  const pollDelayMs = params.pollDelayMs ?? 1_500;
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    const remainingMs = Math.max(1_000, deadline - Date.now());
    const status = await session.callTool('memwal_remember_status', {
      job_id: jobId,
      waitMs: Math.min(pollWaitMs, remainingMs),
    });
    assert.equal(status.isError, false, `MCP remember_status error for ${jobId}: ${status.text}`);

    const landedBlob = BLOB_ID_RE.exec(status.text)?.[1];
    if (landedBlob) {
      return { blobId: landedBlob, jobId };
    }
    if (STILL_UPLOADING_RE.test(status.text)) {
      if (Date.now() + pollDelayMs >= deadline) break;
      await new Promise((r) => setTimeout(r, pollDelayMs));
      continue;
    }
    throw new Error(`MCP remember_status for ${jobId} returned unexpected response: ${status.text}`);
  }

  throw new Error(`MCP remember job ${jobId} did not produce blob_id within ${timeoutMs}ms`);
}
