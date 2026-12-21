import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  account,
  defineDevstack,
  localPackage,
  seal,
  sui,
  walCoin,
  walrus,
} from "@mysten-incubation/devstack";

const HERE = dirname(fileURLToPath(import.meta.url));

export const localnet = sui();
export const publisher = account("publisher", {
  kind: "ephemeral",
  funding: [{ coin: "sui", amount: 50_000_000_000n }],
});
export const localWalrus = walrus({
  local: {
    nodeCount: 4,
  },
});
export const wal = walCoin(localWalrus);
export const benchUser = account("bench_user", {
  kind: "ephemeral",
  funding: [
    { coin: "sui", amount: 50_000_000_000n },
    { coin: wal, amount: 50_000_000_000n },
  ],
});
export const sealKeyServer = seal({
  mode: "local-keygen",
  signer: publisher,
});
export const memwalPkg = localPackage("memwal", {
  sourcePath: resolve(HERE, "../../../contract"),
  publisher,
  excludeFromCodegen: true,
  capture: {
    registryId: "::account::AccountRegistry",
    adminCapId: "::account::AdminCap",
  },
});

export default defineDevstack({
  members: [
    localnet,
    publisher,
    localWalrus,
    benchUser,
    sealKeyServer,
    memwalPkg,
  ],
});
