/**
 * Detect a Walrus MoveAbort caused by an on-chain package version mismatch
 * (i.e. the cached @mysten/walrus client carries package metadata older than
 * what the Walrus system object now points to).
 *
 * The Walrus runtime surfaces this as a MoveAbort raised from
 * `walrus::system::inner_mut` with abort code 1 (EWrongVersion in
 * `contracts/walrus/sources/system.move`).
 *
 * `@mysten/walrus` (via `@mysten/sui`'s `formatMoveAbortMessage`) renders the
 * message in two transport-dependent shapes:
 *   - JSON-RPC (common):  "MoveAbort in 1st command, abort code: 1,
 *                          in '0x<hex>::system::inner_mut' (instruction N)"
 *   - gRPC / GraphQL:     "MoveAbort in 1st command, 'EWrongVersion': <v>,
 *                          in '0x<hex>::system::inner_mut' (line N)"
 *
 * The package component is always a numeric hex address — never the literal
 * "walrus" — so the cross-transport anchor is the `::system::inner_mut`
 * location fragment. We also match the symbolic `EWrongVersion` token when
 * present (gRPC/GraphQL clients).
 *
 * Case-insensitive. Requires `MoveAbort` alongside the anchor so an
 * unrelated log line mentioning "EWrongVersion" won't trigger a refresh.
 */
export function isWalrusPackageVersionMismatch(message: string): boolean {
    if (!message) return false;
    if (!/moveabort/i.test(message)) return false;
    return /::system::inner_mut/i.test(message) || /ewrongversion/i.test(message);
}

/**
 * Enoki percent-encodes the dry-run `message` (`Could%20not%20find…`).
 * `decodeURIComponent` throws on a truncated `%` sequence, so only complete
 * `%HH` bytes are expanded. One pass is enough: production encodes once.
 */
export function decodePercentEscapes(message: string): string {
    return message.replace(/%([0-9a-fA-F]{2})/g, (_match, hex: string) =>
        String.fromCharCode(Number.parseInt(hex, 16)),
    );
}

/**
 * Detect Enoki dry-run or transaction-build failures caused by a transaction
 * that references a Walrus/Sui object version that is stale or ahead of
 * Enoki's backend Sui fullnode. This is recoverable when the sidecar waits
 * briefly, rebuilds the transaction, and resubmits it.
 */
export function isWalrusReferencedObjectStale(message: string): boolean {
    if (!message) return false;
    const decoded = decodePercentEscapes(message);
    if (
        /dry_run_failed/i.test(decoded)
        && /could not find the referenced object/i.test(decoded)
        && /at version/i.test(decoded)
    ) {
        return true;
    }
    return /provided version (?:doesn't|does not) match/i.test(decoded);
}

export type EnokiSponsoredTransactionInvalidation = "expired" | "referenced_object_stale";

export function isEnokiSponsoredTransactionExpired(message: string): boolean {
    if (!message) return false;
    return /sponsored transaction has expired/i.test(message)
        || /"code"\s*:\s*"expired"/i.test(message);
}

export function classifyEnokiSponsoredTransactionInvalidation(
    message: string,
): EnokiSponsoredTransactionInvalidation | null {
    if (isEnokiSponsoredTransactionExpired(message)) {
        return "expired";
    }
    if (isWalrusReferencedObjectStale(message)) {
        return "referenced_object_stale";
    }
    return null;
}

/**
 * Detect Walrus SDK upload failures where register succeeded, but the SDK/RPC
 * path cannot observe the newly-created blob object in transaction effects yet.
 * Retrying `flow.upload({ digest })` against the same register digest is safe
 * and avoids rebuilding a new register transaction.
 */
export function isWalrusBlobObjectMissingFromEffects(message: string): boolean {
    if (!message) return false;
    return /blob object not found in transaction effects/i.test(message);
}

/**
 * A gRPC `getObject` miss for one id. `@mysten/walrus` stores that Error in
 * its DataLoader, so the next `getBlobObject` for the same id fails without
 * asking the RPC again. Distinct from the effects message above.
 */
export function isUnseenSuiObject(message: string): boolean {
    if (!message) return false;
    return /\bobject 0x[0-9a-f]{64} not found\b/i.test(message);
}

/**
 * Detect a Sui owned-object lock / equivocation error: a specific
 * object+version is locked to a competing transaction, so the transaction is
 * rejected by >1/3 of validator stake and is non-retriable within the epoch.
 * Retrying re-fails against the same locked object until the lock clears
 * (typically the next epoch boundary).
 *
 * Mirrors the Rust classifier in `services/server/src/jobs.rs`
 * (`classify_sidecar_error` → `ObjectLockedUntilEpoch`); keep both in sync.
 * Distinct from the recoverable `locked at version` case, where a retry can
 * rebuild against a fresh version.
 *
 * Requires a lock/equivocation-specific anchor. The `non-retriable` /
 * ">1/3 of validators by stake" preamble is NOT lock-specific on its own (a
 * generic invalid MoveAbort is also non-retriable), so it only qualifies when
 * corroborated by object-lock evidence (`Object (` + `locked`) in the same
 * message.
 */
export function isWalrusObjectLockEquivocation(message: string): boolean {
    if (!message) return false;
    const hasLockAnchor =
        /already locked by a different transaction/i.test(message)
        || /reserved for another transaction/i.test(message)
        || /equivocated|equivocation/i.test(message);
    const corroboratedLock =
        (/non-retriable/i.test(message)
            || /rejected as invalid by more than 1\/3 of validators by stake/i.test(message))
        && /object \(/i.test(message)
        && /locked/i.test(message);
    return hasLockAnchor || corroboratedLock;
}
