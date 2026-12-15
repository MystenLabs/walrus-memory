import assert from "node:assert/strict";
import test from "node:test";

import {
    classifyEnokiSponsoredTransactionInvalidation,
    isEnokiSponsoredTransactionExpired,
    isWalrusReferencedObjectStale,
} from "../walrus-error-detection.js";

test("detects Enoki dry-run referenced object stale at explicit version", () => {
    const message =
        "Enoki API error (400): {\"errors\":[{\"code\":\"dry_run_failed\"," +
        "\"message\":\"Error checking transaction input objects: Could not find the " +
        "referenced object 0xea1d755680a7ccd1993dcdde2a71c9cd55f8c9eb2f2d0e1159e41f3f704cef47 " +
        "at version Some(SequenceNumber(899729259))\"}]}";

    assert.equal(isWalrusReferencedObjectStale(message), true);
});

test("detects Enoki dry-run referenced object stale at version None", () => {
    const message =
        "Enoki API error (400): {\"errors\":[{\"code\":\"dry_run_failed\"," +
        "\"message\":\"Error checking transaction input objects: Could not find the " +
        "referenced object 0xef8882011d25fc9ad6efab30a6ca14bb36e000e32cac84629407bc10cd09528c " +
        "at version None\"}]}";

    assert.equal(isWalrusReferencedObjectStale(message), true);
});

test("detects a percent-encoded Enoki dry-run referenced object stale message", () => {
    // Production job fa5f9506: Enoki returned the dry-run sentence with
    // spaces as %20, so the literal-space regex never armed the rebuild loop.
    const message =
        "Enoki API error (400): {\"errors\":[{\"code\":\"dry_run_failed\"," +
        "\"message\":\"Error%20checking%20transaction%20input%20objects:%20Could%20not%20find%20the%20" +
        "referenced%20object%200xa2cf3a6d91952320d2f8262826e9f56b9520829934b8405e90ccb1963103a472%20" +
        "at%20version%20Some(SequenceNumber(1025755045))\"}]}";

    assert.equal(isWalrusReferencedObjectStale(message), true);
    assert.equal(
        classifyEnokiSponsoredTransactionInvalidation(message),
        "referenced_object_stale",
    );
});

test("leaves a truncated percent escape in place instead of throwing", () => {
    const message =
        "dry_run_failed Could%20not%20find%20the%20referenced%20object 0xabc at%20version %";
    assert.equal(isWalrusReferencedObjectStale(message), true);
    assert.equal(
        isWalrusReferencedObjectStale("dry_run_failed Could+not+find+the+referenced+object at+version"),
        false,
    );
});

test("does not match unrelated dry-run or object errors", () => {
    assert.equal(isWalrusReferencedObjectStale("dry_run_failed: MoveAbort in balance::split"), false);
    assert.equal(isWalrusReferencedObjectStale("Could not find the referenced object 0xabc"), false);
    assert.equal(isWalrusReferencedObjectStale("connection refused"), false);
    assert.equal(isWalrusReferencedObjectStale(""), false);
});

test("detects Enoki sponsored transaction expiration", () => {
    const message =
        "Enoki API error (400): {\"errors\":[{\"code\":\"expired\"," +
        "\"message\":\"Sponsored transaction has expired\"}]}";

    assert.equal(isEnokiSponsoredTransactionExpired(message), true);
    assert.equal(classifyEnokiSponsoredTransactionInvalidation(message), "expired");
});

test("classifies Enoki object visibility lag as rebuildable invalidation", () => {
    const message =
        "Enoki API error (400): {\"errors\":[{\"code\":\"dry_run_failed\"," +
        "\"message\":\"Error checking transaction input objects: Could not find the " +
        "referenced object 0x78043f83bf219f750d65e454d6b72a4142e6abf2b7e88a641175fb523bc5c1ca " +
        "at version None\"}]}";

    assert.equal(classifyEnokiSponsoredTransactionInvalidation(message), "referenced_object_stale");
});

test("does not classify unrelated Enoki 400 errors as rebuildable", () => {
    const message =
        "Enoki API error (400): {\"errors\":[{\"code\":\"dry_run_failed\"," +
        "\"message\":\"MoveAbort in balance::split\"}]}";

    assert.equal(isEnokiSponsoredTransactionExpired(message), false);
    assert.equal(classifyEnokiSponsoredTransactionInvalidation(message), null);
});

test("detects Enoki transaction_build_failed provided version skew as stale referenced object", () => {
    // Production WALM-1139: Enoki's backend fullnode lagged 1-2 versions behind
    // mysten-rpc.mainnet.sui.io right after certify_blob on set-metadata-batch.
    const prodMessage =
        "Enoki API error (400): {\"errors\":[{\"code\":\"transaction_build_failed\"," +
        "\"message\":\"provided version doesn't match for object 0x8af74bd9..., " +
        "provided: 1141509253 actual: 0x440a0c83\"}]}";
    const percentEncoded =
        "Enoki API error (400): {\"errors\":[{\"code\":\"transaction_build_failed\"," +
        "\"message\":\"provided%20version%20doesn%27t%20match%20for%20object%200x8af74bd9\"}]}";

    assert.equal(isWalrusReferencedObjectStale(prodMessage), true);
    assert.equal(classifyEnokiSponsoredTransactionInvalidation(prodMessage), "referenced_object_stale");
    assert.equal(isWalrusReferencedObjectStale(percentEncoded), true);
    assert.equal(classifyEnokiSponsoredTransactionInvalidation(percentEncoded), "referenced_object_stale");

    // Deterministic transaction_build_failed errors must not trigger rebuild retries.
    const deterministic =
        "Enoki API error (400): {\"errors\":[{\"code\":\"transaction_build_failed\"," +
        "\"message\":\"CommandArgumentError\"}]}";
    assert.equal(isWalrusReferencedObjectStale(deterministic), false);
    assert.equal(classifyEnokiSponsoredTransactionInvalidation(deterministic), null);
});
