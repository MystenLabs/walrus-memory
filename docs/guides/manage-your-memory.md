---
title: Manage Your Memory
description: Browse, search, organize, renew, and delete the memories your Walrus Memory account holds, from the dashboard and through the SDK.
keywords: [manage memory, browse, search, delete, namespace, epoch, renew, extend, dashboard, MemWal, Walrus]
---

Your Walrus Memory account accumulates memories over time. See what you have stored, organize it with namespaces, renew memories before they expire, and delete the ones you no longer want, from the dashboard or through the SDK.

## Prerequisites

- A Sui wallet that owns the memories you want to manage.
- For SDK access, a delegate key and account ID from the dashboard. See [SDK Quickstart](/sdk/quick-start).

Connect your wallet to open the dashboard:

| **Network** | **Dashboard** |
| --- | --- |
| Mainnet | [memory.walrus.xyz](https://memory.walrus.xyz) |
| Testnet | [dev.memwal.ai](https://dev.memwal.ai) |

## Browse and search

You do not browse memories by name or folder. You search them by meaning: give a natural language query, and recall returns the closest matches, scoped to your memory space. Recall works the same whether an agent runs it or you run it to check what you stored.

```ts
const result = await memwal.recall({
  query: "What are the user's food preferences?",
  limit: 10,
});

for (const memory of result.results) {
  console.log(memory.distance.toFixed(3), memory.text);
}
```

Each result carries a `distance`, where a smaller number means a closer match. Raise `limit` to see more results per query. Recall searches only the client's namespace unless you pass a different `namespace`.

### Preview stored content

From code, `recall` returns the decrypted `text` of each match, so you can read stored content programmatically. Preview a memory before deleting it, because deletion cannot be undone; the [Delete old memories](/guides/delete-old-memories) guide covers previewing content in the dashboard delete flow.

## Organize with namespaces

A namespace is a label you assign to group related memories. One account can hold many namespaces, and each one is a separate memory space that recall and restore treat independently.

Use namespaces to keep unrelated memory apart:

- `personal` for preferences, notes, and personal context.
- `work` for work knowledge and conversations.
- `research` for findings and references.

You set the namespace when you create the client, and every write and recall on that client uses it by default:

```ts
const memwal = MemWal.create({
  key: process.env.MEMWAL_PRIVATE_KEY!,
  accountId: process.env.MEMWAL_ACCOUNT_ID!,
  serverUrl: process.env.MEMWAL_SERVER_URL,
  namespace: "personal",
});
```

Storing into one namespace never affects another, and recall in `personal` never returns a `work` memory. For the full model, including how the app ID adds a second isolation boundary, see [Memory Space](/fundamentals/concepts/memory-space).

<Tip>
Choose namespaces before you write at scale. Because recall and restore match a namespace exactly, splitting or merging memories across namespaces later means re-writing them. A small, stable set of namespaces is easier to manage than many overlapping ones.
</Tip>

## Renew memories

A memory persists on Walrus for the number of epochs you paid for. An epoch is about 2 weeks on Mainnet and about 1 day on Testnet. When the epochs run out, Walrus drops the blob and the memory disappears. Renewal extends the memory's underlying Walrus `Blob` object for more epochs: the blob keeps its blob ID and its place in the relayer's index, and only its expiry epoch moves forward, so renewal never re-uploads the content.

Renewal covers two cases:

1. **Console uploads:** New assets that you upload through the console renew automatically.
2. **Self-managed and agent-owned assets:** Renew at the storage layer by extending the `Blob` object on Walrus. For how expiry and extension work, and how an autonomous agent runs an extend-before-expiry loop, see [Tracking Agent-Owned Blobs and Storage](/fundamentals/architecture/tracking-agent-storage) and [How an Agent Funds Walrus Storage](/fundamentals/architecture/funding-storage).

<Warning>
Renew before the expiry epoch, not after. Once a blob lapses, you cannot recover its content, and you cannot renew a lapsed memory. Track expiry epochs and renew with a margin to spare.
</Warning>

## Delete memories

Deletion permanently destroys the owned Walrus `Blob` object on Sui and removes the memory from MemWal's search index. You cannot undo it, so preview a memory before you delete it. Delete a single post-migration blob or a batch of older memories from the dashboard or from code:

1. **Dashboard (browser wallets and zkLogin):** Open the **Delete memories** panel at `/dashboard`, keep **Post-migration** selected (or switch to **Pre-migration** for older records), preview and check a single blob or multiple rows, and sign the sponsored Sui transaction in your connected wallet or zkLogin session without exporting a private key. See [Delete memories](/guides/delete-old-memories) for verification steps, cache and copy limits, and the fallback support path.
2. **Programmatic:** Use the Security Delete API (`scope=current` or `scope=legacy`) to list tracked blobs, prepare a single-blob or batch sponsored transaction, and submit the wallet signature after a dry run. See [Delete memories programmatically](/guides/delete-memories-programmatically).

<Warning>
Both deletion paths are permanent onchain actions, though HTTP aggregator caches and any plaintext copies previously read by clients remain subject to their own retention windows. Start with a preview in the dashboard or a dry run in the API, review every blob ID, and only then delete.
</Warning>

## Rebuild the index

The search index lives in the relayer's database, not in your browser, so switching devices does not lose it. If recall does not return memories you know you stored, the relayer's index might lack rows for those blobs, for example after a database loss or reset, or when you point a fresh self-hosted relayer at your account. Walrus holds the permanent record, so restore rebuilds the index from it.

Restore rediscovers the blobs your account owns in a namespace and re-indexes any the relayer does not already have:

```ts
const result = await memwal.restore("personal");
console.log(`restored=${result.restored} skipped=${result.skipped} total=${result.total}`);
```

Restore inspects onchain blobs in unspecified order, up to `limit` (default 10). `total` counts only blobs inside the sidecar's owner-wide candidate fetch for that call, not every blob in the namespace. Call again while `truncated=true` (already-indexed blobs are skipped). Raising `limit` only lets restore see more blobs when `source_capped=true` and `limit < 20`. When `source_capped=true` and `truncated=false`, blobs past the owner-wide candidate cap stay out of reach. Restore is safe to run more than once, because it skips blobs the relayer already indexed. For the full restore flow, see [How Storage Works](/fundamentals/architecture/how-storage-works).
