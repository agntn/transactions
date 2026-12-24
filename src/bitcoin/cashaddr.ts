import { toWords } from "@agntn/encodings/bech32";

const ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATORS = [0x98f2bc8e61n, 0x79b76d99e2n, 0xf33e5fb3c4n, 0xae2eabe2a8n, 0x1e4f43e470n];

/** One prefix for testnet3, testnet4, scalenet and chipnet, Bitcoin Cash Node src/chainparams.cpp. */
const PREFIX = "bchtest";

/**
 * The CashAddr polymod, on BigInt because its 40-bit residue outgrows number's bitwise operators.
 * @param digits - The prefix and payload digits, then eight zeros in place of the checksum
 * @returns {bigint} The checksum
 */
function polymod(digits: readonly number[]): bigint {
  let checksum = 1n;
  for (const value of digits) {
    const top = checksum >> 35n;
    checksum = ((checksum & 0x07ffffffffn) << 5n) ^ BigInt(value);
    for (const [bit, generator] of GENERATORS.entries()) {
      if ((top >> BigInt(bit)) & 1n) checksum ^= generator;
    }
  }
  return checksum ^ 1n;
}

/**
 * Writes a script hash as CashAddr for the test networks. Mainnet belongs to `@agntn/chains`.
 * @param hash - 20 bytes for P2SH, 32 for P2SH32
 * @returns {string} The address with its prefix
 */
export function encodeTestnetCashAddr(hash: Uint8Array): string {
  /** Type 1, a script hash, in bits 3 to 6 and the size code below. */
  const version = hash.length === 32 ? 0x0b : 0x08;
  const payload = toWords(Uint8Array.of(version, ...hash));
  const prefix = Array.from(PREFIX, (character) => (character.codePointAt(0) ?? 0) & 31);
  const checksum = polymod([...prefix, 0, ...payload, 0, 0, 0, 0, 0, 0, 0, 0]);
  const digits = Array.from({ length: 8 }, (_, index) =>
    Number((checksum >> BigInt(5 * (7 - index))) & 31n),
  );
  return `${PREFIX}:${[...payload, ...digits].map((digit) => ALPHABET.charAt(digit)).join("")}`;
}
