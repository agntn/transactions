import { base64 } from "@agntn/encodings/base64";
import { decodeHex } from "../core/bytes.ts";
import { isHex, MAX_PACKET_BYTES, MAX_PACKET_TEXT } from "./packet.ts";

/** One cursor for the signatures and the message they cover. */
export class Reader {
  readonly #bytes: Uint8Array;
  #offset = 0;

  constructor(transaction: string) {
    if (typeof transaction !== "string")
      throw new TypeError("Expected a base64 or hex transaction");
    if (transaction.length > MAX_PACKET_TEXT)
      throw new RangeError("Solana transaction text too long");
    const text = transaction.trim();
    this.#bytes = isHex(text)
      ? decodeHex(text.replace(/^0x/iu, ""), "Transaction bytes")
      : base64.decode(text, { canonical: true });
    if (this.#bytes.length > MAX_PACKET_BYTES) {
      throw new RangeError(`A Solana transaction takes at most ${MAX_PACKET_BYTES} bytes`);
    }
  }

  get remaining(): Uint8Array {
    return this.#bytes.subarray(this.#offset);
  }

  byte(): number {
    const value = this.#bytes[this.#offset];
    if (value === undefined) throw new RangeError("Solana transaction ends early");
    this.#offset++;
    return value;
  }

  take(length: number): Uint8Array {
    const start = this.#offset;
    this.#offset += length;
    if (this.#offset > this.#bytes.length) throw new RangeError("Solana transaction ends early");
    return this.#bytes.subarray(start, this.#offset);
  }

  /* A compact-u16 has seven bits per byte, two in the third. */
  length(): number {
    let value = 0;
    for (let shift = 0; ; shift += 7) {
      const byte = this.byte();
      if ((shift > 0 && byte === 0) || (shift === 14 && byte > 3)) {
        throw new RangeError("Invalid Solana compact-u16 length");
      }
      value |= (byte & 0x7f) << shift;
      if (byte < 0x80) return value;
    }
  }

  bytes(): Uint8Array {
    return this.take(this.length());
  }

  vector<T>(read: () => T): T[] {
    const count = this.length();
    const items: T[] = [];
    for (let i = 0; i < count; i++) items.push(read());
    return items;
  }
}
