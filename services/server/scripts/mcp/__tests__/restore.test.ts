import test from "node:test";
import assert from "node:assert/strict";
import { formatRestoreResult, MEMWAL_RESTORE_DESCRIPTION } from "../tools/restore.js";

test("memwal_restore page slice at limit 10 without source_capped says call again", () => {
    const text = formatRestoreResult(
        {
            namespace: "my-app",
            total: 25,
            restored: 10,
            skipped: 15,
            truncated: true,
        },
        10,
    );

    assert.match(text, /^Restore partially complete/);
    assert.match(text, /truncated=true/);
    assert.match(text, /source_capped=false/);
    assert.match(text, /More blobs remain to restore/);
    assert.match(text, /call again/);
    assert.doesNotMatch(text, /increase limit|raise limit/i);
});

test("memwal_restore raises limit only when source_capped and limit < 20", () => {
    const text = formatRestoreResult(
        {
            namespace: "my-app",
            total: 0,
            restored: 0,
            skipped: 0,
            failed: 0,
            truncated: true,
            source_capped: true,
        },
        10,
    );

    assert.match(text, /raise limit to 20 or more/i);
    assert.doesNotMatch(text, /download\/embed blip/);
});

test("memwal_restore mentions raise-limit after a transient page when the cap can still grow", () => {
    const text = formatRestoreResult(
        {
            namespace: "my-app",
            total: 10,
            restored: 0,
            skipped: 0,
            failed: 0,
            truncated: true,
            source_capped: true,
        },
        10,
    );

    assert.match(text, /download\/embed blip/);
    assert.match(text, /retry the same limit/);
    assert.match(text, /raise limit to 20 or more/i);
});

test("memwal_restore page slice at saturated limit notes the cap when source_capped", () => {
    const text = formatRestoreResult(
        {
            namespace: "my-app",
            total: 100,
            restored: 20,
            skipped: 80,
            truncated: true,
            source_capped: true,
        },
        20,
    );

    assert.match(text, /^Restore partially complete/);
    assert.match(text, /truncated=true/);
    assert.match(text, /source_capped=true/);
    assert.match(text, /call again/);
    assert.match(text, /owner-wide candidate cap/);
    assert.doesNotMatch(text, /raise limit|increase limit/i);
});

test("memwal_restore reports a finished page when restore is not truncated and not capped", () => {
    const text = formatRestoreResult({
        namespace: "my-app",
        total: 10,
        restored: 10,
        skipped: 0,
        truncated: false,
    });

    assert.match(text, /^Restore page finished/);
    assert.match(text, /truncated=false/);
    assert.match(text, /source_capped=false/);
    assert.doesNotMatch(text, /not proof the sidecar saw every blob/);
    assert.doesNotMatch(text, /More blobs remain to restore/);
    assert.doesNotMatch(text, /do not retry/);
});

test("memwal_restore treats an omitted legacy truncated field as false", () => {
    const text = formatRestoreResult({
        namespace: "legacy",
        total: 1,
        restored: 1,
        skipped: 0,
    });

    assert.match(text, /^Restore page finished/);
    assert.match(text, /truncated=false/);
    assert.match(text, /source_capped=false/);
    assert.doesNotMatch(text, /not proof the sidecar saw every blob/);
});

test("memwal_restore prints failed and source_capped next to the other counts", () => {
    const text = formatRestoreResult({
        namespace: "my-app",
        total: 10,
        restored: 7,
        skipped: 0,
        failed: 3,
        truncated: false,
        source_capped: false,
    });

    assert.match(text, /failed=3/);
    assert.match(text, /restored=7/);
    assert.match(text, /skipped=0/);
    assert.match(text, /source_capped=false/);
});

test("memwal_restore defaults omitted failed to 0", () => {
    const text = formatRestoreResult({
        namespace: "legacy",
        total: 1,
        restored: 1,
        skipped: 0,
        truncated: false,
    });

    assert.match(text, /failed=0/);
});

test("memwal_restore hints retry not raise-limit when the page is only transients", () => {
    const text = formatRestoreResult(
        {
            namespace: "my-app",
            total: 10,
            restored: 0,
            skipped: 0,
            failed: 0,
            truncated: true,
        },
        10,
    );

    assert.match(text, /^Restore partially complete/);
    assert.match(text, /failed=0/);
    assert.match(text, /download\/embed blip/);
    assert.match(text, /retry the same limit/);
    assert.doesNotMatch(text, /raise limit|increase limit/i);
});

test("memwal_restore finished page while owner-wide cap hit says do not retry", () => {
    const text = formatRestoreResult(
        {
            namespace: "work",
            total: 3,
            restored: 0,
            skipped: 3,
            failed: 0,
            truncated: false,
            source_capped: true,
        },
        100,
    );

    assert.match(text, /^Restore page finished/);
    assert.match(text, /truncated=false/);
    assert.match(text, /source_capped=true/);
    assert.match(text, /do not retry/);
    assert.match(text, /owner-wide candidate cap/);
    assert.doesNotMatch(text, /raise limit|increase limit|call again/i);
});

test("memwal_restore empty namespace with source_capped notes the cap once", () => {
    const text = formatRestoreResult(
        {
            namespace: "pcl301",
            total: 0,
            restored: 0,
            skipped: 0,
            failed: 0,
            truncated: false,
            source_capped: true,
        },
        100,
        [
            { name: "pcl302", memory_count: 15, storage_used: 4096 },
            { name: "work", memory_count: 8, storage_used: 2048 },
        ],
    );

    assert.match(text, /This restore query discovered 0 matching blobs in namespace "pcl301"\./);
    assert.match(text, /Did you mean namespace "pcl302" \(15 memories\)\?/);
    assert.match(text, /owner-wide candidate cap/);
    assert.match(text, /do not retry/);
    const note =
        "Blobs past the owner-wide candidate cap aren't visible to restore, so the namespace may hold more than total.";
    assert.equal(text.split(note).length - 1, 1, "cap note must appear once");
});

test("memwal_restore states 0 on-chain blobs and suggests close namespaces when namespace is empty", () => {
    const text = formatRestoreResult(
        {
            namespace: "pcl301",
            total: 0,
            restored: 0,
            skipped: 0,
            failed: 0,
            truncated: false,
        },
        10,
        [
            { name: "pcl302", memory_count: 15, storage_used: 4096 },
            { name: "work", memory_count: 8, storage_used: 2048 },
        ],
    );

    assert.match(text, /This restore query discovered 0 matching blobs in namespace "pcl301"\./);
    assert.match(text, /Did you mean namespace "pcl302" \(15 memories\)\?/);
    assert.match(text, /Existing namespaces: "pcl302" \(15\), "work" \(8\)\./);
    assert.doesNotMatch(text, /do not retry/);
});

test("memwal_restore description names source_capped and has no WALM- id", () => {
    assert.match(MEMWAL_RESTORE_DESCRIPTION, /source_capped/);
    assert.match(
        MEMWAL_RESTORE_DESCRIPTION,
        /Raising limit only lets restore see more blobs when source_capped=true/,
    );
    assert.doesNotMatch(MEMWAL_RESTORE_DESCRIPTION, /WALM-/);
});
