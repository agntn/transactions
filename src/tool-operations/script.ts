import type { ToolResult } from "@agntn/tools";
import type { Network } from "../bitcoin/address.ts";
import {
  address,
  type CashScriptAddressOptions,
  type CashScriptAddressType,
  type ScriptAddressOptions,
  type ScriptAddressType,
} from "../bitcoin/script/address.ts";
import { multisig } from "../bitcoin/script/multisig.ts";
import type { SCRIPT_CHAINS } from "../tool-contract.ts";

type ScriptChain = (typeof SCRIPT_CHAINS)[number];
type WrapperTexts = Partial<Record<ScriptAddressType | CashScriptAddressType, string>>;

/** A script, or the keys of a multisig, and where its addresses go. */
export interface ScriptAddressInput {
  readonly script?: string;
  readonly threshold?: number;
  readonly publicKeys?: readonly string[];
  readonly sorted?: boolean;
  readonly chain?: ScriptChain;
  readonly network?: Network;
}

/** Addresses that pay to one script, with the reason a wrapper refuses it. */
export interface ScriptAddressDetails {
  readonly chain: ScriptChain;
  readonly network: Network;
  /** The script hashed, written out when the tool built it from keys. */
  readonly script: string;
  readonly addresses: Readonly<WrapperTexts>;
  readonly refused?: Readonly<WrapperTexts>;
  readonly warnings?: readonly string[];
}

/** Ways to pay to a script on each chain, in the order the tool lists them. */
const WRAPPERS: Readonly<
  Record<ScriptChain, readonly (ScriptAddressOptions | CashScriptAddressOptions)[]>
> = {
  bitcoin: [{ addressType: "p2sh" }, { addressType: "p2wsh" }, { addressType: "p2sh-p2wsh" }],
  bitcoincash: [
    { chain: "bitcoincash", addressType: "p2sh" },
    { chain: "bitcoincash", addressType: "p2sh32" },
  ],
};

const UNCOMPRESSED_WARNING =
  "Uncompressed keys make P2WSH and P2SH-P2WSH spends non-standard, so nodes don't relay them";

/**
 * Reads the script argument or builds the multisig. A blank script or no keys count as absent.
 * @param input - The arguments
 * @returns {Uint8Array} The script to hash
 * @throws {TypeError} When it gets both, neither, or multisig options without keys
 */
function readScript(input: ScriptAddressInput): Uint8Array {
  const { threshold, publicKeys = [], sorted } = input;
  const script = input.script?.trim() ?? "";
  if ((script === "") === (publicKeys.length === 0)) {
    throw new TypeError("Pass either script, or publicKeys with threshold");
  }
  if (script === "") {
    if (threshold === undefined) throw new TypeError("publicKeys need a threshold");
    return multisig(publicKeys, { threshold, sorted });
  }
  if (threshold !== undefined || sorted === true) {
    throw new TypeError("threshold and sorted go with publicKeys, not with script");
  }
  return Uint8Array.fromHex(script);
}

/**
 * Writes the address of each wrapper the chain has, or the reason it refuses the script.
 * @param script - Redeem or witness script
 * @param target - Chain and network of the addresses
 * @returns {{ addresses: WrapperTexts; refused: WrapperTexts }} One text per wrapper, in order
 */
function wrapScript(
  script: Uint8Array,
  target: { readonly chain: ScriptChain; readonly network: Network },
): { addresses: WrapperTexts; refused: WrapperTexts } {
  const { chain, network } = target;
  const addresses: WrapperTexts = {};
  const refused: WrapperTexts = {};
  for (const wrapper of WRAPPERS[chain]) {
    try {
      addresses[wrapper.addressType] = address(script, { ...wrapper, network });
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      refused[wrapper.addressType] = error.message;
    }
  }
  return { addresses, refused };
}

/**
 * Gets every address of a script or of an m-of-n multisig on Bitcoin or Bitcoin Cash.
 * @param input - Script, or the keys and threshold, with an optional chain and network
 * @returns {ToolResult<ScriptAddressDetails>} An address per wrapper, or why it refuses the script
 */
export function getScriptAddress(input: ScriptAddressInput): ToolResult<ScriptAddressDetails> {
  const { chain = "bitcoin", network = "mainnet", publicKeys = [] } = input;
  const script = readScript(input);
  const { addresses, refused } = wrapScript(script, { chain, network });
  const warnings =
    chain === "bitcoin" && publicKeys.some((key) => key.length === 130)
      ? [UNCOMPRESSED_WARNING]
      : [];
  const lines = [
    ...(publicKeys.length === 0 ? [] : [`Script: ${script.toHex()} (${script.length} bytes)`]),
    ...WRAPPERS[chain].map(
      ({ addressType: type }) =>
        `${type.toUpperCase()}: ${addresses[type] ?? `none, ${refused[type]}`}`,
    ),
    ...warnings,
  ];
  return {
    content: [{ type: "text", text: lines.join("\n") }],
    details: {
      chain,
      network,
      script: script.toHex(),
      addresses,
      ...(Object.keys(refused).length === 0 ? {} : { refused }),
      ...(warnings.length === 0 ? {} : { warnings }),
    },
  };
}
