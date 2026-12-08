export interface McpSession {
  callTool: (name: string, args: Record<string, unknown>) => Promise<{ isError: boolean; text: string }>;
  close: () => Promise<void>;
}

/** Drive the live relayer Streamable HTTP MCP endpoint (`POST /api/mcp`). */
export async function openMcpSession(
  serverUrl: string,
  seedHex: string,
  accountId: string,
): Promise<McpSession> {
  let sessionId: string | null = null;
  let reqId = 1;

  const postRpc = async (payload: Record<string, unknown>, expectReply = true): Promise<any> => {
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      authorization: `Bearer ${seedHex}`,
      'x-memwal-account-id': accountId,
      'x-memwal-client': 'renewal-e2e',
    };
    if (sessionId) headers['mcp-session-id'] = sessionId;
    const res = await fetch(`${serverUrl}/api/mcp`, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(65_000),
    });
    const sid = res.headers.get('mcp-session-id');
    if (sid) sessionId = sid;
    const raw = await res.text();
    if (!res.ok) throw new Error(`MCP HTTP ${res.status}: ${raw.slice(0, 300)}`);
    if (!expectReply || !raw.trim()) return null;
    const ct = res.headers.get('content-type') ?? '';
    if (ct.includes('text/event-stream')) {
      const dataLine = raw.split(/\r?\n/).filter((l) => l.startsWith('data:')).pop();
      if (!dataLine) throw new Error(`MCP SSE missing data event: ${raw.slice(0, 200)}`);
      return JSON.parse(dataLine.slice(5).trim());
    }
    return JSON.parse(raw);
  };

  await postRpc({
    jsonrpc: '2.0',
    id: reqId++,
    method: 'initialize',
    params: {
      protocolVersion: '2025-06-18',
      capabilities: {},
      clientInfo: { name: 'renewal-e2e', version: '1.0.0' },
    },
  });
  await postRpc({ jsonrpc: '2.0', method: 'notifications/initialized' }, false);

  return {
    callTool: async (name, args) => {
      const resp = await postRpc({
        jsonrpc: '2.0',
        id: reqId++,
        method: 'tools/call',
        params: { name, arguments: args },
      });
      if (resp?.error) throw new Error(`MCP tool ${name} RPC error: ${JSON.stringify(resp.error)}`);
      const result = resp?.result ?? {};
      const text = Array.isArray(result.content)
        ? result.content.map((c: any) => String(c?.text ?? '')).join('\n')
        : '';
      return { isError: result.isError === true, text };
    },
    close: async () => {
      if (!sessionId) return;
      await fetch(`${serverUrl}/api/mcp`, {
        method: 'DELETE',
        headers: {
          authorization: `Bearer ${seedHex}`,
          'x-memwal-account-id': accountId,
          'mcp-session-id': sessionId,
        },
        signal: AbortSignal.timeout(10_000),
      }).catch(() => {});
    },
  };
}
