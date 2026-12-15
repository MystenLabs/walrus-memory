import test from "node:test";
import assert from "node:assert/strict";
import express from "express";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";
import { Transaction, TransactionDataBuilder } from "@mysten/sui/transactions";

const writer = new Ed25519Keypair();
const sponsor = new Ed25519Keypair();
process.env.SERVER_SUI_PRIVATE_KEYS = writer.getSecretKey();
process.env.SUI_NETWORK = "testnet";
process.env.WALRUS_PACKAGE_ID = `0x${"a".repeat(64)}`;
process.env.WALRUS_DIRECT_UPLOAD = "true";
process.env.ENOKI_API_KEY = "mock-enoki-key";
process.env.DURABLE_ENOKI_REGISTER_ENABLED = "true";
process.env.SIDECAR_ENABLE_LEGACY_SEAL_ABI = "true";
process.env.ENOKI_TRANSIENT_MAX_ATTEMPTS = "2";
process.env.ENOKI_TRANSIENT_BASE_DELAY_MS = "100";
process.env.ENOKI_INVALIDATED_MAX_ATTEMPTS = "3";
process.env.ENOKI_INVALIDATED_BASE_DELAY_MS = "100";

const { getWalrusClient, suiClient } = await import("../sidecar/clients.js");
const { DURABLE_UPLOAD_PROTOCOL_VERSION, ENOKI_API_BASE_URL } = await import("../sidecar/config.js");
const { registerWalrusMetadataRoutes } = await import("../sidecar/routes/walrus-metadata.js");
const { registerWalrusUploadJournalRoute, resetUploadStepFlightsForTests } =
    await import("../sidecar/routes/walrus-upload-journal.js");

async function buildSponsoredResponse(
    transactionBlockKindBytes: string,
    sender: string,
    handle: string,
    version: number,
): Promise<{ bytes: string; digest: string; handle: string }> {
    const tx = Transaction.fromKind(transactionBlockKindBytes);
    tx.setSender(sender);
    tx.setGasOwner(sponsor.toSuiAddress());
    tx.setGasBudget(10_000_000n);
    tx.setGasPrice(1n);
    tx.setGasPayment([{
        objectId: `0x${"d".repeat(64)}`,
        version: String(version),
        digest: "11111111111111111111111111111111",
    }]);
    const bytes = await tx.build();
    return {
        bytes: Buffer.from(bytes).toString("base64"),
        digest: TransactionDataBuilder.getDigestFromBytes(bytes),
        handle,
    };
}

test("POST /walrus/set-metadata* recovers from Enoki 400 version skew and emits 503 SHARED_SERVICE_UNAVAILABLE after submissionStarted", async (t) => {
    const blobObjectId = `0x${"b".repeat(64)}`;
    const owner = `0x${"1".repeat(64)}`;
    const packageId = `0x${"2".repeat(64)}`;
    let objectResolveCalls = 0;
    let sponsorCalls = 0;
    let executedDigest = "";
    let scenario: "version_skew" | "post_submit_outage" = "version_skew";

    t.mock.method(suiClient, "getObject", async () => ({
        object: { owner: { AddressOwner: writer.toSuiAddress() } },
    }));
    t.mock.method(suiClient.core, "resolveTransactionPlugin", () => (
        async (data: { inputs: Array<Record<string, any>> }, _options: unknown, next: () => Promise<void>) => {
            objectResolveCalls += 1;
            for (const input of data.inputs) {
                if (input.$kind === "UnresolvedObject") {
                    input.$kind = "Object";
                    input.Object = {
                        $kind: "ImmOrOwnedObject",
                        ImmOrOwnedObject: {
                            objectId: input.UnresolvedObject.objectId,
                            version: String(1141509253 + objectResolveCalls),
                            digest: "11111111111111111111111111111111",
                        },
                    };
                    delete input.UnresolvedObject;
                }
            }
            await next();
        }
    ));
    t.mock.method(suiClient, "waitForTransaction", async ({ digest }: { digest: string }) => ({
        $kind: "Transaction",
        Transaction: { digest, status: { success: true } },
    }));

    const nativeFetch = globalThis.fetch;
    t.mock.method(globalThis, "fetch", async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = String(input);
        assert.ok(url.startsWith(ENOKI_API_BASE_URL), `unexpected external request: ${url}`);
        const payload = JSON.parse(String(init?.body));
        if (url.endsWith("/transaction-blocks/sponsor")) {
            sponsorCalls += 1;
            if (scenario === "post_submit_outage") {
                if (sponsorCalls === 1) {
                    const sponsored = await buildSponsoredResponse(
                        payload.transactionBlockKindBytes, payload.sender, "meta-expired-handle", sponsorCalls,
                    );
                    return Response.json({ data: { bytes: sponsored.bytes, digest: sponsored.handle } });
                }
                return Response.json(
                    { errors: [{ code: "transaction_build_failed", message: "Service Unavailable" }] },
                    { status: 400 },
                );
            }
            if (sponsorCalls === 1) {
                return Response.json(
                    {
                        errors: [{
                            code: "transaction_build_failed",
                            message:
                                "provided version doesn't match for object 0x8af74bd9..., provided: 1141509253 actual: 0x440a0c83",
                        }],
                    },
                    { status: 400 },
                );
            }
            const sponsored = await buildSponsoredResponse(
                payload.transactionBlockKindBytes,
                payload.sender,
                "meta-handle-1",
                sponsorCalls,
            );
            executedDigest = sponsored.digest;
            return Response.json({ data: { bytes: sponsored.bytes, digest: sponsored.handle } });
        }
        if (scenario === "post_submit_outage") {
            return Response.json(
                { errors: [{ code: "expired", message: "Sponsored transaction has expired" }] },
                { status: 400 },
            );
        }
        assert.equal(payload.digest, "meta-handle-1");
        return Response.json({ data: { digest: executedDigest } });
    });

    const app = express();
    registerWalrusMetadataRoutes(app);
    const server = app.listen(0, "127.0.0.1");
    await new Promise<void>((resolve) => server.once("listening", resolve));
    t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
    const address = server.address();
    assert.ok(address && typeof address !== "string");

    const response = await nativeFetch(`http://127.0.0.1:${address.port}/walrus/set-metadata-batch`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
            blobs: [{ blobObjectId, namespace: "default" }],
            owner,
            packageId,
            sealAbi: "v1",
            keyIndex: 0,
        }),
    });
    const body = await response.json();
    assert.equal(response.status, 200, JSON.stringify(body));
    assert.equal(body.transferred, 1);
    assert.equal(body.digest, executedDigest);
    assert.equal(body.transferStatus, "ok");
    assert.equal(sponsorCalls, 2, "must fail once on version skew and succeed on rebuild retry");
    assert.equal(
        objectResolveCalls,
        2,
        "submitRebuildableWalletTransaction must rebuild fresh tx bytes instead of callEnoki replaying stale bytes",
    );

    // Durable single-blob route: attempt 1 reaches execute (submissionStarted = true)
    // and expires; retry sponsor hits sustained Enoki 400 Service Unavailable.
    // Must classify as HTTP 503 SHARED_SERVICE_UNAVAILABLE, never HTTP 422.
    scenario = "post_submit_outage";
    sponsorCalls = 0;
    const postSubmitResp = await nativeFetch(`http://127.0.0.1:${address.port}/walrus/set-metadata`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ blobObjectId, owner, packageId, sealAbi: "v1", keyIndex: 0 }),
    });
    const postSubmitBody = await postSubmitResp.json();
    assert.equal(postSubmitResp.status, 503, JSON.stringify(postSubmitBody));
    assert.equal(postSubmitBody.code, "SHARED_SERVICE_UNAVAILABLE");
    assert.equal(sponsorCalls, 3, "1 initial sponsor + 2 exhausted retry sponsor attempts");
});

test("POST /walrus/upload-step-v3 retries Enoki 400 Service Unavailable and fails fast on deterministic 400", async (t) => {
    resetUploadStepFlightsForTests();
    t.after(resetUploadStepFlightsForTests);
    const encoded = { step: "encoded", blobId: "test-blob", rootHash: "test-root", unencodedSize: 4 };
    let sponsorCalls = 0;
    let mode: "transient_outage" | "exhausted_outage" | "deterministic_error" = "deterministic_error";

    t.mock.method(getWalrusClient(), "getBlobType", async () => `${process.env.WALRUS_PACKAGE_ID}::blob::Blob`);
    t.mock.method(suiClient.ledgerService, "getServiceInfo", async () => ({
        response: { chainId: "69WiPg3DAQiwdxfncX6wYQ2siKwAe6L9BZthQea3JNMD" },
    }));
    t.mock.method(getWalrusClient(), "writeBlobFlow", () => ({
        encode: async () => encoded,
        register: () => {
            const tx = new Transaction();
            const walType = `0x${"c".repeat(64)}::wal::WAL`;
            const wal = tx.moveCall({
                target: "0x2::coin::redeem_funds",
                typeArguments: [walType],
                arguments: [tx.withdrawal({ amount: 1n, type: walType })],
            });
            tx.moveCall({ target: "0x2::coin::destroy_zero", typeArguments: [walType], arguments: [wal] });
            return tx;
        },
    }));

    const nativeFetch = globalThis.fetch;
    t.mock.method(globalThis, "fetch", async (input: Parameters<typeof fetch>[0], init?: RequestInit) => {
        const url = String(input);
        assert.ok(url.startsWith(ENOKI_API_BASE_URL), `unexpected external request: ${url}`);
        const payload = JSON.parse(String(init?.body));
        sponsorCalls += 1;
        if (mode === "deterministic_error") {
            return Response.json(
                { errors: [{ code: "transaction_build_failed", message: "CommandArgumentError" }] },
                { status: 400 },
            );
        }
        if (mode === "exhausted_outage" || sponsorCalls === 1) {
            return Response.json(
                { errors: [{ code: "transaction_build_failed", message: "Service Unavailable" }] },
                { status: 400 },
            );
        }
        const sponsored = await buildSponsoredResponse(
            payload.transactionBlockKindBytes,
            payload.sender,
            "reg-handle-1",
            sponsorCalls,
        );
        return Response.json({ data: { bytes: sponsored.bytes, digest: sponsored.handle } });
    });

    const app = express();
    registerWalrusUploadJournalRoute(app);
    const server = app.listen(0, "127.0.0.1");
    await new Promise<void>((resolve) => server.once("listening", resolve));
    t.after(() => new Promise<void>((resolve) => server.close(() => resolve())));
    const address = server.address();
    assert.ok(address && typeof address !== "string");

    const postUploadStep = async (jobId: string) => {
        const resp = await nativeFetch(`http://127.0.0.1:${address.port}/walrus/upload-step-v3`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
                data: Buffer.from("test").toString("base64"),
                keyIndex: 0,
                jobId,
                epochs: 1,
                uploadProtocolVersion: DURABLE_UPLOAD_PROTOCOL_VERSION,
                resumeStep: encoded,
            }),
        });
        return { status: resp.status, body: await resp.json() };
    };

    // Run deterministic rejection first (releases the upload permit immediately)
    // before the continuable register_prepared checkpoint holds the job slot.
    const deterministic = await postUploadStep("enoki-400-deterministic");
    assert.equal(deterministic.status, 503);
    assert.equal(deterministic.body.code, "NO_SIDE_EFFECT");
    assert.equal(deterministic.body.causeCode, undefined);
    assert.match(deterministic.body.error, /CommandArgumentError/);
    assert.equal(sponsorCalls, 1, "deterministic Enoki 400 must fail fast without retrying");

    // Exhausted Enoki 400 Service Unavailable pre-submit must propagate
    // causeCode: SHARED_SERVICE_UNAVAILABLE so Rust parks it on congestion requeue.
    sponsorCalls = 0;
    mode = "exhausted_outage";
    const exhausted = await postUploadStep("enoki-400-service-unavailable-exhausted");
    assert.equal(exhausted.status, 503, JSON.stringify(exhausted.body));
    assert.equal(exhausted.body.code, "NO_SIDE_EFFECT");
    assert.equal(exhausted.body.causeCode, "SHARED_SERVICE_UNAVAILABLE");
    assert.equal(sponsorCalls, 2, "callEnoki must exhaust both attempts before surfacing SHARED_SERVICE_UNAVAILABLE");

    sponsorCalls = 0;
    mode = "transient_outage";
    const recovered = await postUploadStep("enoki-400-service-unavailable");
    assert.equal(recovered.status, 200, JSON.stringify(recovered.body));
    assert.ok(recovered.body.registerTransaction?.digest);
    assert.equal(sponsorCalls, 2, "callEnoki must retry Enoki 400 Service Unavailable once");
});
