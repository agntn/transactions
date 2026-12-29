/** What fits after the IPv6 and UDP headers. */
export const MAX_PACKET_BYTES = 1232;

/** Hex with room for 0x and a final CRLF. */
export const MAX_PACKET_TEXT = MAX_PACKET_BYTES * 2 + 4;

/**
 * Up to twelve signatures: 0 in hex, A to D in base64.
 * @param text - Transaction without leading whitespace
 * @returns {boolean} Whether to read hex
 */
export function isHex(text: string): boolean {
  return text.startsWith("0");
}
