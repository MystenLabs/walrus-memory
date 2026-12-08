---
title: "Configuration"
description: >-
  Reference for all Walrus Memory SDK configuration shapes including MemWalConfig,
  MemWalManualConfig, and WithMemWalOptions, with field descriptions and behavioral rules.
keywords:
  - Walrus Memory
  - MemWal
  - configuration
  - SDK
  - MemWalConfig
  - WithMemWalOptions
goal:
  description: Find the correct configuration object shape for your Walrus Memory integration path, understand each required and optional field, and apply the right defaults for your environment.
  requires:
    - has_frontmatter:
        - title
        - description
        - keywords
      label: Has required frontmatter fields
    - min_words: 300
      label: Needs more content depth
    - has_questions: true
      label: Needs questions for AI search visibility
    - has_answer: true
      label: Needs answer summary for AI citation
questions:
  - "What configuration options does the Walrus Memory SDK support?"
  - "What is the difference between MemWalConfig and MemWalManualConfig?"
  - "How do I configure withMemWal options for AI middleware?"
answer: >-
  The Walrus Memory SDK uses three configuration shapes: MemWalConfig for the standard
  relayer-backed client, MemWalManualConfig for direct Sui signing and encryption, and
  WithMemWalOptions for AI middleware. Each shape requires a delegate key and account ID,
  with optional fields for server URL, namespace, SEAL, and Walrus settings.
---

Use this page to pick the right config shape quickly.

## `MemWalConfig`

Used by:

- `MemWal.create(config)`
- `withMemWal(model, options)`

| Field | Required | Notes |
| --- | --- | --- |
| `key` | yes | Delegate private key: hex (optionally `0x`-prefixed), `suiprivkey1...`, or `Uint8Array` |
| `accountId` | yes | MemWalAccount object ID on Sui |
| `serverUrl` | no | Relayer URL. Default: `https://relayer.memory.walrus.xyz` |
| `namespace` | no | Default memory boundary. Default: `"default"` |
| `requestTimeoutMs` | no | Deadline for one relayer request. Default: `30000`. A non-positive or non-finite value falls back to `30000`. `restore` and `analyze` use their own 60s deadlines. `recall` uses `recallTimeoutMs` |
| `recallTimeoutMs` | no | Abort budget for the `/api/recall` request itself. Default: `15000`. `0` disables the deadline |
| `preflightTimeoutMs` | no | Per-round-trip budget for the unauthenticated preflights (`GET /version`, `/health`, `/config`). Default: `5000` |

`RecallOptions.timeoutMs` overrides `recallTimeoutMs` for a single `recall()` call. The recall clock starts after the preflights resolve, so a slow `/health` is never charged against it.

## `MemWalManualConfig`

Used by:

- `MemWalManual.create(config)`

Core fields:

| Field | Required | Notes |
| --- | --- | --- |
| `key` | yes | Delegate private key: hex (optionally `0x`-prefixed), `suiprivkey1...`, or `Uint8Array` |
| `serverUrl` | no | Relayer URL |
| `embeddingApiKey` | yes | OpenAI/OpenRouter-compatible embedding key |
| `embeddingApiBase` | no | Default: `https://api.openai.com/v1` |
| `embeddingModel` | no | Default: `text-embedding-3-small` |
| `packageId` | yes | Walrus Memory package ID on Sui |
| `registryId` | yes | `AccountRegistry` shared object ID on Sui |
| `accountId` | yes | `MemWalAccount` object ID |
| `namespace` | no | Default namespace |
| `preflightTimeoutMs` | no | Per-round-trip budget for the compatibility preflight. Default: `5000` |

Sui signer fields:

| Field | Required | Notes |
| --- | --- | --- |
| `suiPrivateKey` | one of two | Use for local signing |
| `walletSigner` | one of two | Use a connected browser wallet instead |
| `suiClient` | no | Optional pre-configured Sui client |

Walrus and network fields:

| Field | Required | Notes |
| --- | --- | --- |
| `suiNetwork` | no | `testnet` or `mainnet`. Default: `mainnet` |
| `sealServerConfigs` | no | Full SEAL configs for independent or committee servers. Committee entries require `aggregatorUrl` |
| `sealKeyServers` | no | Legacy override for independent SEAL key server object IDs |
| `sealThreshold` | no | Default: `2`, capped to total configured server weight |
| `walrusEpochs` | no | Default: `50` |
| `walrusAggregatorUrl` | no | Walrus download endpoint. Defaults follow `suiNetwork` |
| `walrusPublisherUrl` | no | Walrus upload endpoint. Defaults follow `suiNetwork` |

## `WithMemWalOptions`

`withMemWal(model, options)` accepts all `MemWalConfig` fields plus:

| Field | Required | Notes |
| --- | --- | --- |
| `maxMemories` | no | Default: `5` |
| `autoSave` | no | Default: `true` |
| `minRelevance` | no | Default: `0.3` |
| `debug` | no | Default: `false` |

## Rules That Matter

- `namespace` defaults to `"default"` when omitted.
- A blown `recall()` deadline throws `MemWalRequestTimeout` (`status` 504). On `MemWal`, preflight fetches and SEAL `SessionKey.create` also throw `MemWalRequestTimeout` with `phase` `"preflight GET /..."` or `"preflight SessionKey.create"`. On `MemWalManual`, SEAL `SessionKey.create` throws `MemWalRequestTimeout` (`phase` `"preflight SessionKey.create"`) while compatibility preflight fetches throw `TimeoutError`. `isTimeoutError()` matches both.
- `MemWal` is the default relayer-handled path.
- `MemWalManual` is the manual client path, but it still uses the relayer for registration, search, and restore.
- `withMemWal` builds on top of `MemWal`, so it uses the same relayer-backed config shape.
- `MemWalManual` now defaults to `mainnet` network settings unless you pass `suiNetwork: "testnet"`.
- `sealServerConfigs` takes priority over `sealKeyServers`; `sealKeyServers` remains supported for legacy independent key server lists.
- Relayer/sidecar SEAL defaults use Mysten's initial committee aggregator on `testnet`. `mainnet` keeps the legacy independent key server pair until an official mainnet committee aggregator is available.
- `MemWalManual` keeps the legacy independent testnet default for compatibility. Pass `sealServerConfigs` to use a committee aggregator manually.
- Use `sealServerConfigs` to override the built-in default with another committee by providing `objectId`, `weight`, and `aggregatorUrl`.

## Relayer configuration

The fields above configure the client SDKs. If you run your own relayer, its behavior is configured through environment variables rather than these config objects. One option to be aware of is the Sui RPC transport, `SUI_GRPC_URL`. Set this to a Sui gRPC fullnode URL to route the relayer's Sui calls through gRPC instead of JSON-RPC. It covers both the write path (Walrus register and certify, Seal, and Enoki build) and the blob query and restore path. It is empty by default, which keeps JSON-RPC. This option exists to migrate ahead of the Sui JSON-RPC sunset in July 2026.

For the full list of relayer settings, see the [Environment Variables](/reference/environment-variables) reference and the [Self-Hosting](/relayer/self-hosting) guide.
