/**
 * Joins byte arrays in order. They come as a list, since a block sized transaction has more
 * parts than a call takes arguments.
 * @param parts - The arrays to join
 * @returns {Uint8Array} Every byte of every part
 */
export function concatBytes(parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  const joined = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    joined.set(part, offset);
    offset += part.length;
  }
  return joined;
}

/**
 * Reads big endian bytes as a number.
 * @param bytes - The bytes, empty for 0
 * @returns {bigint} The number
 */
export function bytesToNumber(bytes: Uint8Array): bigint {
  return bytes.length === 0 ? 0n : BigInt(`0x${bytes.toHex()}`);
}

/**
 * Writes r, s or a tweak as 64 hex digits, the form `@agntn/curves` reads.
 * @param scalar - Number below 2^256
 * @returns {string} Zero padded hex
 */
export function scalarHex(scalar: bigint): string {
  return scalar.toString(16).padStart(64, "0");
}

/**
 * Reads hex the caller passed.
 * @param value - Hex without 0x
 * @param name - What the error calls it
 * @returns {Uint8Array} The bytes
 * @throws {TypeError} When the value is no even-length hex
 */
export function decodeHex(value: unknown, name: string): Uint8Array {
  if (typeof value !== "string" || !/^(?:[0-9a-f]{2})*$/iu.test(value)) {
    throw new TypeError(`${name} must be hex without 0x`);
  }
  return Uint8Array.fromHex(value);
}
