import { hash160 } from "@agntn/hashes/ripemd160";
import { sha256 } from "@agntn/hashes/sha2";
import { HARDENED_OFFSET } from "@agntn/keys/bip32";
import { concatBytes } from "../../core/bytes.ts";
import { bitcoinAddress, readNetwork, type Network } from "../address.ts";
import { numberPush, OP, pushOf } from "../opcodes.ts";
import { MAX_MULTISIG_KEYS, MAX_P2SH_SCRIPT_SIZE } from "../script/limits.ts";
import { multisigScript, sortKeys } from "../script/multisig.ts";
import { branchHash, leafHash, outputKey } from "../taproot.ts";
import { templateScript, type OutputKind } from "../templates.ts";
import {
  CHECKSUM_CHARSET,
  CHECKSUM_LENGTH,
  checksum as computeChecksum,
  splitChecksum,
} from "./checksum.ts";
import { parseKey, type KeyScope, type Part } from "./keys.ts";

/** Network of the addresses. */
export interface DescriptorOptions {
  readonly network?: Network;
}

/** What a descriptor pays to at one index. */
export interface DescriptorOutput {
  /** The output script, the scriptPubKey. */
  readonly script: Uint8Array;
  readonly address: string;
}

/** A descriptor read and checked, ready to derive. */
export interface Descriptor {
  /** The BIP380 checksum of the descriptor as given. */
  readonly checksum: string;
  /** Whether a key ends in `/*`, so each index gives another output. */
  readonly ranged: boolean;
  /** The output at an index, which a ranged descriptor needs and any other refuses. */
  readonly derive: (index?: number) => DescriptorOutput;
}

/** A top level expression: the output it writes and the bytes inside at each index. */
interface TopLevel {
  readonly kind: OutputKind;
  readonly payload: Part;
}

/** Most keys `multi_a` takes, Core's limit. */
const MAX_MULTI_A_KEYS = 999;

/** Deepest script tree BIP341 lets a control block prove. */
const MAX_TREE_DEPTH = 128;

/** Eight characters of the checksum alphabet. */
const CHECKSUM_PATTERN = new RegExp(`^[${CHECKSUM_CHARSET}]{${CHECKSUM_LENGTH}}$`, "u");

/**
 * Names an expression in an error without echoing what might be a key.
 * @param name - Text before the parenthesis
 * @returns {string} `name()` for a plain name, otherwise a neutral word
 */
function shown(name: string): string {
  return /^[a-z_]{1,20}$/u.test(name) ? `${name}()` : "This expression";
}

/**
 * Splits `name(args)` into the name and the text inside.
 * @param text - Script expression
 * @returns {[string, string]} The name and the arguments, or an empty name for anything else
 */
function call(text: string): [string, string] {
  const open = text.indexOf("(");
  if (open <= 0 || !text.endsWith(")")) return ["", text];
  return [text.slice(0, open), text.slice(open + 1, -1)];
}

/**
 * Splits arguments at the commas outside any brackets.
 * @param text - Arguments of one expression
 * @returns {string[]} Each argument
 */
function split(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (const [index, character] of Array.from(text).entries()) {
    if ("([{".includes(character)) depth++;
    else if (")]}".includes(character)) depth--;
    if (depth < 0) throw new TypeError("Descriptor has a closing bracket without its opening one");
    if (character === "," && depth === 0) {
      parts.push(text.slice(start, index));
      start = index + 1;
    }
  }
  if (depth !== 0) throw new TypeError("Descriptor has an opening bracket without its closing one");
  parts.push(text.slice(start));
  return parts;
}

/**
 * Reads the one key argument of `pk`, `pkh` or `wpkh`.
 * @param args - Arguments of the expression
 * @param scope - Expression name, where the key lands and its network
 * @returns {Part} The key
 */
function singleKey(args: string, scope: KeyScope & { readonly name: string }): Part {
  const parts = split(args);
  if (parts.length !== 1 || parts[0] === "" || /[()]/u.test(args)) {
    throw new TypeError(`${scope.name}() takes one key`);
  }
  return parseKey(args, scope);
}

/**
 * Builds on one part, keeping whether it is ranged.
 * @param part - Part to build on
 * @param build - Turns its bytes at one index into the result
 * @returns {Part} The new part
 */
function mapped(part: Part, build: (value: Uint8Array) => Uint8Array): Part {
  return { ranged: part.ranged, at: (index) => build(part.at(index)) };
}

/**
 * Joins parts into one, ranged when any of them is.
 * @param parts - Parts to join
 * @param build - Turns their bytes at one index into the result
 * @returns {Part} The joined part
 */
function joined(
  parts: readonly Part[],
  build: (values: readonly Uint8Array[]) => Uint8Array,
): Part {
  return {
    ranged: parts.some((part) => part.ranged),
    at: (index) => build(parts.map((part) => part.at(index))),
  };
}

/**
 * Reads the threshold and keys of a multisig expression.
 * @param args - Arguments of the expression
 * @param scope - Expression name, where the keys land and their network
 * @returns {[number, Part[]]} The threshold and the keys
 */
function multisigArguments(
  args: string,
  scope: KeyScope & { readonly name: string },
): [number, Part[]] {
  const { name, context } = scope;
  const [threshold = "", ...keys] = split(args);
  const limit = context === "taproot" ? MAX_MULTI_A_KEYS : MAX_MULTISIG_KEYS;
  if (!/^[0-9]{1,4}$/u.test(threshold) || keys.length === 0 || keys.length > limit) {
    throw new TypeError(`${name}() takes a threshold, then 1 to ${limit} keys`);
  }
  const required = Number(threshold);
  if (required < 1 || required > keys.length) {
    throw new RangeError(
      `${name}() threshold must be from 1 to the number of keys, ${keys.length}`,
    );
  }
  return [required, keys.map((key) => parseKey(key, scope))];
}

/**
 * Builds a script inside `sh()` or `wsh()`: `pk`, `pkh`, `multi` or `sortedmulti`.
 * @param text - Script expression
 * @param scope - legacy under `sh()`, segwit under `wsh()`, and the network of the keys
 * @returns {Part} The script
 */
function innerScript(text: string, scope: KeyScope): Part {
  const [name, args] = call(text);
  if (name === "pk") {
    return mapped(singleKey(args, { name, ...scope }), (key) =>
      concatBytes([pushOf(key), Uint8Array.of(OP.CHECKSIG)]),
    );
  }
  if (name === "pkh") {
    return mapped(singleKey(args, { name, ...scope }), (key) =>
      templateScript({ kind: "p2pkh", payload: hash160(key) }),
    );
  }
  if (name === "multi" || name === "sortedmulti") {
    const [threshold, keys] = multisigArguments(args, { name, ...scope });
    return joined(keys, (values) =>
      multisigScript(threshold, name === "multi" ? values : sortKeys(values)),
    );
  }
  const outer = scope.context === "legacy" ? "sh() takes wpkh, wsh," : "wsh() takes";
  throw new TypeError(`${shown(name)} is not allowed here; ${outer} pk, pkh, multi or sortedmulti`);
}

/**
 * The tapscript of `multi_a` or `sortedmulti_a`.
 * @param threshold - Signatures it needs
 * @param keys - x-only keys
 * @returns {Uint8Array} `<k1> OP_CHECKSIG <k2> OP_CHECKSIGADD ... <m> OP_NUMEQUAL`
 */
function multiAScript(threshold: number, keys: readonly Uint8Array[]): Uint8Array {
  const checks = keys.flatMap((key, index) => [
    pushOf(key),
    Uint8Array.of(index === 0 ? OP.CHECKSIG : OP.CHECKSIGADD),
  ]);
  return concatBytes([...checks, numberPush(threshold), Uint8Array.of(OP.NUMEQUAL)]);
}

/**
 * Builds the tapscript of one leaf: `pk`, `pkh`, `multi_a` or `sortedmulti_a`.
 * @param text - Leaf expression
 * @param network - Network of the keys
 * @returns {Part} The leaf script
 */
function leafScript(text: string, network: Network): Part {
  const [name, args] = call(text);
  if (name === "pk" || name === "pkh") {
    return innerScript(text, { context: "taproot", network });
  }
  if (name === "multi_a" || name === "sortedmulti_a") {
    const [threshold, keys] = multisigArguments(args, { name, context: "taproot", network });
    return joined(keys, (values) =>
      multiAScript(threshold, name === "multi_a" ? values : sortKeys(values)),
    );
  }
  throw new TypeError(
    `${shown(name)} is not allowed in a tr() tree; it takes pk, pkh, multi_a or sortedmulti_a`,
  );
}

/**
 * Hashes a script tree, `{A,B}` for a branch, into its Merkle root.
 * @param text - Tree expression
 * @param node - Network of the keys and the branches above this node
 * @returns {Part} The root
 */
function tree(text: string, node: { readonly network: Network; readonly depth: number }): Part {
  const { network, depth } = node;
  if (depth > MAX_TREE_DEPTH) {
    throw new RangeError(`tr() tree is deeper than ${MAX_TREE_DEPTH} levels`);
  }
  if (!text.startsWith("{") || !text.endsWith("}")) {
    return mapped(leafScript(text, network), (script) => leafHash(script));
  }
  const [left, right, ...rest] = split(text.slice(1, -1));
  if (left === undefined || right === undefined || rest.length > 0) {
    throw new TypeError("A tr() branch {A,B} holds exactly two parts");
  }
  const below = { network, depth: depth + 1 };
  const first = tree(left, below);
  const second = tree(right, below);
  return {
    ranged: first.ranged || second.ranged,
    at: (index) => branchHash(first.at(index), second.at(index)),
  };
}

/**
 * The Taproot output key of an internal key and an optional tree.
 * @param args - Arguments of `tr()`
 * @param network - Network of the keys
 * @returns {Part} The x-only output key
 */
function taproot(args: string, network: Network): Part {
  const [key = "", ...trees] = split(args);
  if (trees.length > 1) throw new TypeError("tr() takes a key and at most one tree");
  const internal = parseKey(key, { context: "taproot", network });
  const root = trees[0] === undefined ? undefined : tree(trees[0], { network, depth: 0 });
  return {
    ranged: internal.ranged || root?.ranged === true,
    at: (index) => {
      const output = outputKey(internal.at(index), root?.at(index));
      if (output === undefined) throw new RangeError("tr() tweak gives no valid output key");
      return output.subarray(1);
    },
  };
}

/**
 * Builds the redeem script of `sh()`: `wpkh`, `wsh`, or a script.
 * @param text - Expression inside `sh()`
 * @param network - Network of the keys
 * @returns {Part} The redeem script
 */
function redeemScript(text: string, network: Network): Part {
  const [name, args] = call(text);
  if (name === "wpkh") {
    return mapped(singleKey(args, { name, context: "segwit", network }), (key) =>
      templateScript({ kind: "p2wpkh", payload: hash160(key) }),
    );
  }
  if (name === "wsh") {
    return mapped(innerScript(args, { context: "segwit", network }), (script) =>
      templateScript({ kind: "p2wsh", payload: sha256(script) }),
    );
  }
  return innerScript(text, { context: "legacy", network });
}

/**
 * Hashes a redeem script, refusing one larger than a spend can push.
 * @param script - Redeem script
 * @returns {Uint8Array} Its HASH160
 */
function redeemHash(script: Uint8Array): Uint8Array {
  if (script.length > MAX_P2SH_SCRIPT_SIZE) {
    throw new RangeError(
      `sh() script is ${script.length} bytes, over the ${MAX_P2SH_SCRIPT_SIZE} a P2SH spend can push`,
    );
  }
  return hash160(script);
}

/**
 * Reads a top level expression.
 * @param text - Descriptor without its checksum
 * @param network - Network of the keys
 * @returns {TopLevel} The output it writes and what goes inside
 */
function topLevel(text: string, network: Network): TopLevel {
  const [name, args] = call(text);
  switch (name) {
    case "pkh": {
      const key = singleKey(args, { name, context: "legacy", network });
      return { kind: "p2pkh", payload: mapped(key, hash160) };
    }
    case "wpkh": {
      const key = singleKey(args, { name, context: "segwit", network });
      return { kind: "p2wpkh", payload: mapped(key, hash160) };
    }
    case "sh":
      return { kind: "p2sh", payload: mapped(redeemScript(args, network), redeemHash) };
    case "wsh": {
      const script = innerScript(args, { context: "segwit", network });
      return { kind: "p2wsh", payload: mapped(script, sha256) };
    }
    case "tr":
      return { kind: "p2tr", payload: taproot(args, network) };
    default:
      throw new TypeError(
        `${shown(name)} has no address here; a descriptor starts with pkh, wpkh, sh, wsh or tr`,
      );
  }
}

/**
 * Checks the checksum a descriptor carries against the one it computes to.
 * @param given - Checksum after `#`
 * @param computed - Checksum of the descriptor
 * @returns {void} Nothing; it throws on a missing or wrong checksum
 */
function assertChecksum(given: string, computed: string): void {
  if (!CHECKSUM_PATTERN.test(given)) {
    throw new TypeError(`Checksum after # must be ${CHECKSUM_LENGTH} characters of the bech32 set`);
  }
  if (given !== computed) {
    throw new TypeError(
      `Checksum ${given} does not match the descriptor, which sums to ${computed}`,
    );
  }
}

/**
 * Checks the index a caller derives at.
 * @param index - Index given, if any
 * @param ranged - Whether the descriptor has a `/*` step
 * @returns {number} The index, 0 for a descriptor without the step
 */
function readIndex(index: number | undefined, ranged: boolean): number {
  if (!ranged) {
    if (index === undefined) return 0;
    throw new TypeError("Descriptor has no /* step, so it takes no index");
  }
  if (index === undefined || !Number.isInteger(index) || index < 0 || index >= HARDENED_OFFSET) {
    throw new RangeError("Ranged descriptor needs an index from 0 to 2^31 - 1");
  }
  return index;
}

/**
 * Reads an output descriptor, checks its checksum when it carries one, and derives its outputs.
 * @param descriptor - `pkh`, `wpkh`, `sh`, `wsh` or `tr` descriptor, with or without `#checksum`
 * @param options - Network of the keys and addresses
 * @returns {Descriptor} The descriptor, already derived once to surface any error
 * @throws {TypeError} When the descriptor, its checksum, a key or the kind of expression is wrong
 * @throws {RangeError} When a threshold, step, script size or network is out of range
 * @throws {Error} When a hex key is no point on secp256k1
 */
export function parse(descriptor: string, options: DescriptorOptions = {}): Descriptor {
  const network = readNetwork(options.network);
  const [body, given] = splitChecksum(descriptor);
  const checksum = computeChecksum(body);
  if (given !== undefined) assertChecksum(given, checksum);
  split(body);
  const { kind, payload } = topLevel(body, network);
  const { ranged } = payload;
  const derive = (index?: number): DescriptorOutput => {
    const template = { kind, payload: payload.at(readIndex(index, ranged)) };
    return { script: templateScript(template), address: bitcoinAddress(template, network) };
  };
  derive(ranged ? 0 : undefined);
  return { checksum, ranged, derive };
}
