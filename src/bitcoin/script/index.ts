/** `@agntn/transactions/bitcoin/script`: multisig scripts and the addresses that pay to a script. */

export { address } from "./address.ts";
export type {
  CashScriptAddressOptions,
  CashScriptAddressType,
  ScriptAddressOptions,
  ScriptAddressType,
} from "./address.ts";
export { MAX_MULTISIG_KEYS, MAX_P2SH_SCRIPT_SIZE, MAX_P2WSH_SCRIPT_SIZE } from "./limits.ts";
export { multisig } from "./multisig.ts";
export type { MultisigOptions } from "./multisig.ts";
export type { Network } from "../address.ts";
