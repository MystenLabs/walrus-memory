import { beforeEach, describe, expect, it, vi } from "vitest";

// WALM-798: a tool-approval POST carries every message id in the thread.
// onFinish updates by id, and the DB predicate (id AND caller chatId) is what
// keeps another user's row unchanged when both ids are submitted.

type StoredMessage = {
  id: string;
  chatId: string;
  role: string;
  parts: unknown;
  attachments: unknown[];
  createdAt: Date;
};

const state = vi.hoisted(() => {
  const USER_B = "22222222-2222-4222-8222-222222222222";
  const CHAT_A = "33333333-3333-4333-8333-333333333333";
  const CHAT_B = "44444444-4444-4444-8444-444444444444";
  const MESSAGE_A = "55555555-5555-4555-8555-555555555555";
  const MESSAGE_B = "66666666-6666-4666-8666-666666666666";
  const ORIGINAL_A = [{ type: "text", text: "A original text" }];
  const ORIGINAL_B = [{ type: "text", text: "B original text" }];
  const FINISHED_A = [{ type: "text", text: "A rewritten by approval" }];
  const FINISHED_B = [{ type: "text", text: "B finished text" }];

  const messages = new Map<string, StoredMessage>();
  const pending = { onFinish: Promise.resolve() };

  const updateMessage = vi.fn(
    async ({
      id,
      chatId,
      parts,
    }: {
      id: string;
      chatId: string;
      parts: unknown;
    }) => {
      const row = messages.get(id);
      if (row && row.chatId === chatId) {
        row.parts = parts;
      }
    }
  );

  const saveMessages = vi.fn(
    async ({ messages: rows }: { messages: StoredMessage[] }) => {
      for (const row of rows) {
        messages.set(row.id, { ...row });
      }
    }
  );

  const auth = vi.fn(async () => ({
    user: { id: USER_B, type: "regular" as const, email: "b@example.com" },
    expires: "",
  }));

  const getChatById = vi.fn(async ({ id }: { id: string }) =>
    id === CHAT_B
      ? {
          id: CHAT_B,
          userId: USER_B,
          title: "B chat",
          visibility: "private" as const,
          createdAt: new Date("2026-01-01T00:00:00.000Z"),
        }
      : null
  );

  const updateChatTitleById = vi.fn(async () => undefined);
  const generateTitleFromUserMessage = vi.fn(async () => "title");
  const streamWrites: unknown[] = [];

  return {
    USER_B,
    CHAT_A,
    CHAT_B,
    MESSAGE_A,
    MESSAGE_B,
    ORIGINAL_A,
    ORIGINAL_B,
    FINISHED_A,
    FINISHED_B,
    messages,
    pending,
    updateMessage,
    saveMessages,
    auth,
    getChatById,
    updateChatTitleById,
    generateTitleFromUserMessage,
    streamWrites,
  };
});

vi.mock("@/app/(auth)/auth", () => ({ auth: state.auth }));

vi.mock("@/lib/db/queries", () => ({
  getChatById: state.getChatById,
  getMessageCountByUserId: vi.fn(async () => 0),
  getMessagesByChatId: vi.fn(async () => []),
  saveChat: vi.fn(async () => undefined),
  updateChatTitleById: state.updateChatTitleById,
  createStreamId: vi.fn(async () => undefined),
  deleteChatById: vi.fn(async () => undefined),
  saveMessages: state.saveMessages,
  updateMessage: state.updateMessage,
}));

vi.mock("ai", () => ({
  convertToModelMessages: vi.fn(async () => []),
  createUIMessageStream: vi.fn(
    (options: {
      execute?: (args: {
        writer: {
          merge: (stream: unknown) => void;
          write: (chunk: unknown) => void;
        };
      }) => Promise<void> | void;
      onFinish?: (event: { messages: unknown[] }) => Promise<void> | void;
    }) => {
      const execPromise = Promise.resolve(
        options.execute?.({
          writer: {
            merge: () => undefined,
            write: (chunk) => {
              state.streamWrites.push(chunk);
            },
          },
        })
      ).then(() => undefined);
      state.pending.onFinish = execPromise.then(() =>
        Promise.resolve(
          options.onFinish?.({
            messages: [
              { id: state.MESSAGE_A, role: "assistant", parts: state.FINISHED_A },
              { id: state.MESSAGE_B, role: "assistant", parts: state.FINISHED_B },
            ],
          })
        ).then(() => undefined)
      );
      return { mocked: true };
    }
  ),
  createUIMessageStreamResponse: vi.fn(
    () => new Response("ok", { status: 200 })
  ),
  generateId: vi.fn(() => "generated-id"),
  stepCountIs: vi.fn(() => ({})),
  streamText: vi.fn(() => ({ toUIMessageStream: vi.fn(() => ({})) })),
}));

vi.mock("@/lib/ai/providers", () => ({
  getLanguageModel: vi.fn(() => ({})),
  getMemWalModel: vi.fn(() => ({})),
}));

vi.mock("@/lib/ai/tools/create-document", () => ({
  createDocument: vi.fn(() => ({})),
}));
vi.mock("@/lib/ai/tools/update-document", () => ({
  updateDocument: vi.fn(() => ({})),
}));
vi.mock("@/lib/ai/tools/request-suggestions", () => ({
  requestSuggestions: vi.fn(() => ({})),
}));
vi.mock("@/lib/ai/tools/save-memory", () => ({
  saveMemory: vi.fn(() => ({})),
}));
vi.mock("@/lib/ai/tools/get-weather", () => ({
  getWeather: {},
}));

vi.mock("../../actions", () => ({
  generateTitleFromUserMessage: state.generateTitleFromUserMessage,
}));

vi.mock("resumable-stream", () => ({
  createResumableStreamContext: vi.fn(),
}));

vi.mock("next/server", () => ({
  after: vi.fn(),
}));

function seedMessages() {
  state.messages.clear();
  state.messages.set(state.MESSAGE_A, {
    id: state.MESSAGE_A,
    chatId: state.CHAT_A,
    role: "assistant",
    parts: structuredClone(state.ORIGINAL_A),
    attachments: [],
    createdAt: new Date("2026-01-01T00:00:00.000Z"),
  });
  state.messages.set(state.MESSAGE_B, {
    id: state.MESSAGE_B,
    chatId: state.CHAT_B,
    role: "assistant",
    parts: structuredClone(state.ORIGINAL_B),
    attachments: [],
    createdAt: new Date("2026-01-01T00:00:01.000Z"),
  });
}

function approvalRequest() {
  return new Request("http://localhost/api/chat", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      id: state.CHAT_B,
      messages: [
        { id: state.MESSAGE_A, role: "assistant", parts: state.ORIGINAL_A },
        { id: state.MESSAGE_B, role: "assistant", parts: state.ORIGINAL_B },
      ],
      selectedChatModel: "openai/gpt-4o-mini",
      selectedVisibilityType: "private",
      useMemWal: false,
    }),
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  state.streamWrites.length = 0;
  state.generateTitleFromUserMessage.mockResolvedValue("title");
  state.auth.mockResolvedValue({
    user: { id: state.USER_B, type: "regular", email: "b@example.com" },
    expires: "",
  });
  seedMessages();
  delete process.env.VERCEL;
  delete process.env.REDIS_URL;
});

describe("POST /api/chat tool approval", () => {
  it("updates B's message and leaves A's parts unchanged", async () => {
    const { POST } = await import("./route");
    const response = await POST(approvalRequest());
    await state.pending.onFinish;

    const body = await response.clone().text();
    expect(response.status, body).toBe(200);
    expect(state.messages.get(state.MESSAGE_A)?.parts).toEqual(state.ORIGINAL_A);
    expect(state.messages.get(state.MESSAGE_B)?.parts).toEqual(state.FINISHED_B);
    expect(state.updateMessage).toHaveBeenCalledWith({
      id: state.MESSAGE_A,
      chatId: state.CHAT_B,
      parts: state.FINISHED_A,
    });
    expect(state.updateMessage).toHaveBeenCalledWith({
      id: state.MESSAGE_B,
      chatId: state.CHAT_B,
      parts: state.FINISHED_B,
    });
  });

  it("does not overwrite the default chat title when title generation returns empty", async () => {
    state.generateTitleFromUserMessage.mockResolvedValueOnce("");
    const newChatId = "77777777-7777-4777-8777-777777777777";
    const { POST } = await import("./route");
    const response = await POST(
      new Request("http://localhost/api/chat", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          id: newChatId,
          message: {
            id: "88888888-8888-4888-8888-888888888888",
            role: "user",
            parts: [{ type: "text", text: "Hello" }],
          },
          selectedChatModel: "openai/gpt-4o-mini",
          selectedVisibilityType: "private",
          useMemWal: false,
        }),
      })
    );
    await state.pending.onFinish;

    expect(response.status).toBe(200);
    expect(state.generateTitleFromUserMessage).toHaveBeenCalledTimes(1);
    expect(state.updateChatTitleById).not.toHaveBeenCalled();
    expect(state.streamWrites).not.toContainEqual(
      expect.objectContaining({ type: "data-chat-title" })
    );
  });
});
