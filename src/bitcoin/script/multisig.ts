import { convertPoint } from "@agntn/curves/secp256k1";
import { concatBytes } from "../../core/bytes.ts";
import { numberPush, OP, pushOf } from "../opcodes.ts";
import { MAX_MULTISIG_KEYS } from "./limits.ts";

/** Signatures a multisig script needs and the order of its keys. */
export interface MultisigOptions {
  /** Signatures it needs, from 1 to the number of keys. */
  readonly threshold: number;
  /** Sort the keys by their bytes, as BIP67 and `sortedmulti` do. */
  readonly sorted?: boolean;
}

/**
 * Orders keys by their bytes, the order BIP67 gives compressed keys.
 * @param keys - Public keys
 * @returns {Uint8Array[]} A sorted copy
 */
export function sortKeys(keys: readonly Uint8Array[]): Uint8Array[] {
  return keys.toSorted((left, right) => (left.toHex() < right.toHex() ? -1 : 1));
}

/**
 * Builds `OP_CHECKMULTISIG` over keys already checked.
 * @param threshold - Signatures it needs, from 1 to the number of keys
 * @param keys - SEC1 public keys, at most 20
 * @returns {Uint8Array} The script
 * @throws {RangeError} When the threshold or the number of keys is out of range
 */
export function multisigScript(threshold: number, keys: readonly Uint8Array[]): Uint8Array {
  if (keys.length === 0 || keys.length > MAX_MULTISIG_KEYS) {
    throw new RangeError(`Multisig takes 1 to ${MAX_MULTISIG_KEYS} keys`);
  }
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > keys.length) {
    throw new RangeError(`Multisig threshold must be an integer from 1 to ${keys.length}`);
  }
  return concatBytes([
    numberPush(threshold),
    ...keys.map((key) => pushOf(key)),
    numberPush(keys.length),
    Uint8Array.of(OP.CHECKMULTISIG),
  ]);
}

/**
 * Builds an m-of-n `OP_CHECKMULTISIG`, the script a multisig address hashes.
 * @param publicKeys - Compressed or uncompressed SEC1 keys as hex, 1 to 20 of them
 * @param options - Signatures it needs and whether to sort the keys
 * @returns {Uint8Array} The script
 * @throws {Error} When a key is no SEC1 point on secp256k1
 * @throws {RangeError} When the threshold or the number of keys is out of range
 */
export function multisig(publicKeys: readonly string[], options: MultisigOptions): Uint8Array {
  const { threshold, sorted = false } = options;
  const keys = publicKeys.map((key) => {
    convertPoint(key);
    return Uint8Array.fromHex(key);
  });
  return multisigScript(threshold, sorted ? sortKeys(keys) : keys);
}
