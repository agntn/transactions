/** `@agntn/transactions/bitcoin/taproot`: the BIP341 hashes that tie a script tree to its output key. */

import { addPoints, convertPoint, multiplyGenerator, secp256k1 } from "@agntn/curves/secp256k1";
import { bytesToNumber, concatBytes } from "../core/bytes.ts";
import { taggedHash } from "./tagged-hash.ts";
import { varBytes } from "./transaction.ts";

/** Leaf version of a tapscript, BIP342. */
const TAPSCRIPT = 0xc0;

/**
 * Hashes one script of a tree, the BIP341 `TapLeaf`.
 * @param script - Leaf script
 * @param version - Leaf version, tapscript by default; a control block names its own
 * @returns {Uint8Array} 32 bytes
 */
export function leafHash(script: Uint8Array, version = TAPSCRIPT): Uint8Array {
  return taggedHash("TapLeaf", concatBytes([Uint8Array.of(version), varBytes(script)]));
}

/**
 * Tells which of two nodes BIP341 hashes first: the smaller one.
 * @param left - One node
 * @param right - The other node
 * @returns {boolean} Whether `left` sorts before or equal to `right`
 */
function sortsFirst(left: Uint8Array, right: Uint8Array): boolean {
  for (const [index, byte] of left.entries()) {
    const difference = byte - (right[index] ?? 0);
    if (difference !== 0) return difference < 0;
  }
  return true;
}

/**
 * Hashes two nodes of a tree into the `TapBranch` above them, whichever comes first.
 * @param left - One node, a leaf or a branch
 * @param right - The other node
 * @returns {Uint8Array} 32 bytes
 */
export function branchHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  const pair = sortsFirst(left, right) ? [left, right] : [right, left];
  return taggedHash("TapBranch", concatBytes(pair));
}

/**
 * Tweaks an internal key by the root of its script tree into the key a Taproot output holds.
 * @param internalKey - x-only internal key
 * @param root - Root of the tree, left out when only the key can spend
 * @returns {Uint8Array | undefined} Compressed key with its parity, undefined when none exists
 */
export function outputKey(internalKey: Uint8Array, root?: Uint8Array): Uint8Array | undefined {
  const commitment = root === undefined ? internalKey : concatBytes([internalKey, root]);
  const tweak = bytesToNumber(taggedHash("TapTweak", commitment));
  if (tweak >= secp256k1.n) return undefined;
  const key = `02${internalKey.toHex()}`;
  try {
    const tweaked = tweak === 0n ? convertPoint(key) : addPoints(key, multiplyGenerator(tweak));
    return Uint8Array.fromHex(tweaked);
  } catch {
    return undefined;
  }
}
