import { sha256 } from "@agntn/hashes/sha2";
import { concatBytes } from "../core/bytes.ts";

/**
 * Hashes data under a BIP340 tag, so a hash made for one use never passes for another.
 * @param tag - Tag such as `TapSighash`
 * @param data - What to hash
 * @returns {Uint8Array} 32 bytes
 */
export function taggedHash(tag: string, data: Uint8Array): Uint8Array {
  const prefix = sha256(new TextEncoder().encode(tag));
  return sha256(concatBytes([prefix, prefix, data]));
}
