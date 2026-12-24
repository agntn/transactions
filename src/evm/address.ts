import { keccak256 } from "@agntn/hashes/keccak";

/**
 * Writes the address of a public key, the last 20 bytes of its keccak256, in EIP-55 case.
 * @param publicKey - Uncompressed SEC1 key as hex
 * @returns {string} 0x and 40 hex digits
 */
export function evmAddress(publicKey: string): string {
  const digits = keccak256(Uint8Array.fromHex(publicKey).subarray(1)).subarray(-20).toHex();
  const digest = keccak256(new TextEncoder().encode(digits)).toHex();
  const cased = Array.from(digits, (digit, index) =>
    Number.parseInt(digest.charAt(index), 16) >= 8 ? digit.toUpperCase() : digit,
  );
  return `0x${cased.join("")}`;
}
