import test from "node:test";
import assert from "node:assert/strict";
import type { Server } from "node:http";

const { Ed25519Keypair } = await import("@mysten/sui/keypairs/ed25519");
const { normalizeSuiAddress } = await import("@mysten/sui/utils");

const serverKey = new Ed25519Keypair();
const serverAddr = serverKey.toSuiAddress();
const renewalWriter1 = new Ed25519Keypair().toSuiAddress();
const renewalWriter2Short = "0x1234";
const renewalWriter2 = normalizeSuiAddress(renewalWriter2Short);
const untrustedAddr = new Ed25519Keypair().toSuiAddress();

process.env.SERVER_SUI_PRIVATE_KEYS = serverKey.getSecretKey();
process.env.TRUSTED_BLOB_UPLOADER_ADDRESSES = `${renewalWriter1.toUpperCase()}, ${renewalWriter2Short}, ${serverAddr}`;
process.env.SIDECAR_AUTH_TOKEN = "trusted-uploader-test-token";
process.env.SUI_NETWORK = "testnet";
process.env.SUI_GRPC_URL = "https://trusted.testnet.example";
process.env.WALRUS_PACKAGE_ID = `0x${"a".repeat(64)}`;

const {
    EXTRA_TRUSTED_BLOB_UPLOADER_ADDRESSES,
    SERVER_SUI_ADDRESSES,
    SERVER_SUI_ADDRESS_SET,
    TRUSTED_BLOB_UPLOADER_ADDRESSES,
    parseTrustedBlobUploaderAddresses,
} = await import("../sidecar/config.js");
const { filterTrustedBlobCandidates } = await import("../sidecar/routes/walrus-query.js");
const { getWalrusClient, suiClient, suiGraphqlClient } = await import("../sidecar/clients.js");
const { createSidecarApp } = await import("../sidecar/app.js");

const testnetChainId = "69WiPg3DAQiwdxfncX6wYQ2siKwAe6L9BZthQea3JNMD";
(suiClient.ledgerService as any).getServiceInfo = async () => ({
    response: { chainId: testnetChainId, chain: "testnet" },
});
(getWalrusClient() as any).getBlobType = async () => `0x${"a".repeat(64)}::blob::Blob`;
(suiGraphqlClient as any).query = async () => ({
    data: { chainIdentifier: testnetChainId },
});

test("parseTrustedBlobUploaderAddresses normalizes, deduplicates, and rejects invalid addresses", () => {
    assert.deepEqual(parseTrustedBlobUploaderAddresses(undefined), []);
    assert.deepEqual(parseTrustedBlobUploaderAddresses(" ,  "), []);
    assert.deepEqual(
        parseTrustedBlobUploaderAddresses(` 0xAB , ${normalizeSuiAddress("0xab")}, 0x01 `),
        [normalizeSuiAddress("0xab"), normalizeSuiAddress("0x1")],
    );

    for (const bad of ["not-hex", "suiprivkey1qqqqqq", "1234", `0x${"f".repeat(65)}`, "0xzz"]) {
        assert.throws(
            () => parseTrustedBlobUploaderAddresses(bad),
            /invalid TRUSTED_BLOB_UPLOADER_ADDRESSES/,
            `expected rejection for ${bad}`,
        );
    }
});

test("TRUSTED_BLOB_UPLOADER_ADDRESSES extends provenance set without modifying SERVER_SUI_ADDRESSES", () => {
    assert.deepEqual(SERVER_SUI_ADDRESSES, [serverAddr]);
    assert.deepEqual(EXTRA_TRUSTED_BLOB_UPLOADER_ADDRESSES, [
        renewalWriter1,
        renewalWriter2,
        serverAddr,
    ]);
    assert.equal(SERVER_SUI_ADDRESS_SET.has(serverAddr), true);
    assert.equal(SERVER_SUI_ADDRESS_SET.has(renewalWriter1), true);
    assert.equal(SERVER_SUI_ADDRESS_SET.has(renewalWriter2), true);
    assert.equal(SERVER_SUI_ADDRESS_SET.has(untrustedAddr), false);
    assert.deepEqual(TRUSTED_BLOB_UPLOADER_ADDRESSES, [serverAddr, renewalWriter1, renewalWriter2]);
});

test("filterTrustedBlobCandidates trusts Blobs created by TRUSTED_BLOB_UPLOADER_ADDRESSES", async () => {
    const owner = new Ed25519Keypair().toSuiAddress();
    const candidates = [
        { objectId: "0xblob1", owner: { AddressOwner: owner }, previousTransaction: "tx1" },
        { objectId: "0xblob2", owner: { AddressOwner: owner }, previousTransaction: "tx2" },
        { objectId: "0xblob3", owner: { AddressOwner: owner }, previousTransaction: "tx3" },
    ];
    const senderByObj: Record<string, string> = {
        "0xblob1": serverAddr,
        "0xblob2": renewalWriter1,
        "0xblob3": untrustedAddr,
    };

    const trusted = await filterTrustedBlobCandidates(
        candidates,
        owner,
        "req-1",
        async (blob) => senderByObj[blob.objectId] ?? null,
    );
    assert.deepEqual(
        trusted.map((b) => b.objectId),
        ["0xblob1", "0xblob2"],
    );
});

test("/ready keeps serverKeyAddresses pool-only and exposes trustedBlobUploaderAddresses", async () => {
    const server: Server = await new Promise((resolve) => {
        const s = createSidecarApp().listen(0, "127.0.0.1", () => resolve(s));
    });
    try {
        const address = server.address();
        assert.ok(address && typeof address !== "string");
        const res = await fetch(`http://127.0.0.1:${address.port}/ready`);
        assert.equal(res.status, 200);
        const body = (await res.json()) as {
            serverKeyCount: number;
            serverKeyAddresses: string[];
            trustedBlobUploaderAddresses: string[];
        };
        assert.equal(body.serverKeyCount, 1);
        assert.deepEqual(body.serverKeyAddresses, [serverAddr]);
        assert.deepEqual(body.trustedBlobUploaderAddresses, [
            serverAddr,
            renewalWriter1,
            renewalWriter2,
        ]);
    } finally {
        await new Promise<void>((resolve, reject) => {
            server.close((err) => (err ? reject(err) : resolve()));
        });
    }
});
