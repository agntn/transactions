import { hash160 } from "@agntn/hashes/ripemd160";
import { sha256 } from "@agntn/hashes/sha2";
import { bitcoinAddress, cashScriptAddress, readNetwork, type Network } from "../address.ts";
import { hash256 } from "../hashes.ts";
import { templateScript } from "../templates.ts";
import {
  MAX_CASH_P2SH_SCRIPT_SIZE,
  MAX_P2SH_SCRIPT_SIZE,
  MAX_P2WSH_SCRIPT_SIZE,
} from "./limits.ts";

/** How a script is paid to: hashed into P2SH, into P2WSH, or into P2WSH nested in P2SH. */
export type ScriptAddressType = "p2sh" | "p2wsh" | "p2sh-p2wsh";

/** How Bitcoin Cash pays to a script: by its HASH160, or by its double SHA-256 as P2SH32. */
export type CashScriptAddressType = "p2sh" | "p2sh32";

/** How the script is paid to and the network of the address. */
export interface ScriptAddressOptions {
  readonly chain?: "bitcoin";
  readonly addressType: ScriptAddressType;
  readonly network?: Network;
}

/** The same for Bitcoin Cash, which has to be named and has no witness types. */
export interface CashScriptAddressOptions {
  readonly chain: "bitcoincash";
  readonly addressType: CashScriptAddressType;
  readonly network?: Network;
}

/** One way to pay to a script: the most bytes a spend can carry and the address of the rest. */
interface Wrapper {
  readonly limit: number;
  readonly address: (script: Uint8Array, network: Network) => string;
}

const BITCOIN: Readonly<Record<ScriptAddressType, Wrapper>> = {
  p2sh: {
    limit: MAX_P2SH_SCRIPT_SIZE,
    address: (script, network) =>
      bitcoinAddress({ kind: "p2sh", payload: hash160(script) }, network),
  },
  p2wsh: {
    limit: MAX_P2WSH_SCRIPT_SIZE,
    address: (script, network) =>
      bitcoinAddress({ kind: "p2wsh", payload: sha256(script) }, network),
  },
  "p2sh-p2wsh": {
    limit: MAX_P2WSH_SCRIPT_SIZE,
    address: (script, network) => {
      const redeem = templateScript({ kind: "p2wsh", payload: sha256(script) });
      return bitcoinAddress({ kind: "p2sh", payload: hash160(redeem) }, network);
    },
  },
};

const BITCOIN_CASH: Readonly<Record<CashScriptAddressType, Wrapper>> = {
  p2sh: {
    limit: MAX_CASH_P2SH_SCRIPT_SIZE,
    address: (script, network) => cashScriptAddress(hash160(script), network),
  },
  p2sh32: {
    limit: MAX_CASH_P2SH_SCRIPT_SIZE,
    address: (script, network) => cashScriptAddress(hash256(script), network),
  },
};

/**
 * Picks how the script is paid to, refusing a chain or type outside the tables.
 * @param options - Chain and address type
 * @returns {Wrapper} The wrapper
 * @throws {RangeError} For an unknown chain, or a type the chain doesn't have
 */
function readWrapper(options: ScriptAddressOptions | CashScriptAddressOptions): Wrapper {
  const { chain = "bitcoin", addressType } = options;
  if (chain !== "bitcoin" && chain !== "bitcoincash") {
    throw new RangeError("Chain must be bitcoin or bitcoincash");
  }
  const wrappers: Readonly<Record<string, Wrapper>> = chain === "bitcoin" ? BITCOIN : BITCOIN_CASH;
  const wrapper = Object.hasOwn(wrappers, addressType) ? wrappers[addressType] : undefined;
  if (wrapper === undefined) {
    throw new RangeError(
      chain === "bitcoin"
        ? "Address type must be p2sh, p2wsh or p2sh-p2wsh"
        : "Bitcoin Cash address type must be p2sh or p2sh32",
    );
  }
  return wrapper;
}

/**
 * Writes the address that pays to a script: P2SH, P2WSH or P2WSH nested in P2SH on Bitcoin,
 * P2SH or P2SH32 on Bitcoin Cash.
 * @param script - Redeem or witness script: on Bitcoin 520 bytes at most for P2SH and 10,000 for
 *   the others, on Bitcoin Cash 9,997
 * @param options - Chain, how the script is paid to and the network of the address
 * @returns {string} The address
 * @throws {RangeError} When the script is empty or too large to spend, or an option is unknown
 */
export function address(
  script: Uint8Array,
  options: ScriptAddressOptions | CashScriptAddressOptions,
): string {
  const wrapper = readWrapper(options);
  const network = readNetwork(options.network);
  if (script.length === 0) throw new RangeError("Script must not be empty");
  if (script.length > wrapper.limit) {
    throw new RangeError(
      `${options.addressType.toUpperCase()} takes a script of at most ${wrapper.limit} bytes, this one is ${script.length}`,
    );
  }
  return wrapper.address(script, network);
}
