import { concatBytes } from "../core/bytes.ts";

/** The opcodes this package writes or looks for. */
export const OP = {
  PUSHDATA1: 0x4c,
  PUSHDATA2: 0x4d,
  PUSHDATA4: 0x4e,
  ONE: 0x51,
  DUP: 0x76,
  EQUAL: 0x87,
  EQUALVERIFY: 0x88,
  NUMEQUAL: 0x9c,
  HASH160: 0xa9,
  CODESEPARATOR: 0xab,
  CHECKSIG: 0xac,
  CHECKSIGVERIFY: 0xad,
  CHECKMULTISIG: 0xae,
  CHECKMULTISIGVERIFY: 0xaf,
  CHECKSIGADD: 0xba,
} as const;

/** One opcode of a script; a push carries its data. */
export interface ScriptOperation {
  readonly opcode: number;
  readonly data?: Uint8Array;
  /** The opcode with its length bytes and data, as the script holds them. */
  readonly bytes: Uint8Array;
}

/**
 * Reads the data length a push opcode announces.
 * @param script - Whole script
 * @param offset - Position of the opcode
 * @returns {[number, number]} Length bytes the opcode takes, then the data length
 */
function pushHeader(script: Uint8Array, offset: number): [number, number] {
  const opcode = script[offset] ?? 0;
  if (opcode < OP.PUSHDATA1) return [0, opcode];
  const width = opcode === OP.PUSHDATA1 ? 1 : opcode === OP.PUSHDATA2 ? 2 : 4;
  let length = 0;
  for (let index = width; index >= 1; index--) {
    length = length * 256 + (script[offset + index] ?? 0);
  }
  return [width, length];
}

/**
 * Splits a script into opcodes, stopping where a push runs past the end, as Core's `GetOp` does.
 * @param script - Script bytes
 * @returns {ScriptOperation[]} The opcodes read before the end or the first broken push
 */
export function scriptOperations(script: Uint8Array): ScriptOperation[] {
  const operations: ScriptOperation[] = [];
  let offset = 0;
  while (offset < script.length) {
    const opcode = script[offset] ?? 0;
    if (opcode === 0 || opcode > OP.PUSHDATA4) {
      operations.push({ opcode, bytes: script.subarray(offset, offset + 1) });
      offset += 1;
      continue;
    }
    const [width, length] = pushHeader(script, offset);
    const end = offset + 1 + width + length;
    if (end > script.length) break;
    operations.push({
      opcode,
      data: script.subarray(offset + 1 + width, end),
      bytes: script.subarray(offset, end),
    });
    offset = end;
  }
  return operations;
}

/**
 * The data of every push in a script, skipping other opcodes and empty pushes.
 * @param script - Script bytes
 * @returns {Uint8Array[]} Pushed data in order
 */
export function scriptPushes(script: Uint8Array): Uint8Array[] {
  return scriptOperations(script).flatMap(({ data }) =>
    data === undefined || data.length === 0 ? [] : [data],
  );
}

/**
 * Drops operations from a script, keeping the bytes past the first broken push as they are.
 * @param script - Script bytes
 * @param drops - Whether an operation goes
 * @returns {Uint8Array} The script without them
 */
export function withoutOperations(
  script: Uint8Array,
  drops: (operation: ScriptOperation) => boolean,
): Uint8Array {
  const operations = scriptOperations(script);
  const read = operations.reduce((total, { bytes }) => total + bytes.length, 0);
  const kept = operations.filter((operation) => !drops(operation));
  return concatBytes([...kept.map(({ bytes }) => bytes), script.subarray(read)]);
}

/**
 * Pushes data the way Core's `CScript() << data` does: a direct push up to 75 bytes, then the
 * shortest `OP_PUSHDATA`.
 * @param data - Bytes to push
 * @returns {Uint8Array} The push opcode, its length bytes and the data
 */
export function pushOf(data: Uint8Array): Uint8Array {
  const { length } = data;
  const header =
    length < OP.PUSHDATA1
      ? [length]
      : length <= 0xff
        ? [OP.PUSHDATA1, length]
        : length <= 0xffff
          ? [OP.PUSHDATA2, length & 0xff, length >>> 8]
          : [
              OP.PUSHDATA4,
              length & 0xff,
              (length >>> 8) & 0xff,
              (length >>> 16) & 0xff,
              length >>> 24,
            ];
  return concatBytes([Uint8Array.from(header), data]);
}

/**
 * Pushes a number as Core's `CScript() << n` does: `OP_1` to `OP_16`, else its minimal bytes.
 * @param value - Number from 1 up
 * @returns {Uint8Array} The opcode or the push
 */
export function numberPush(value: number): Uint8Array {
  if (value <= 16) return Uint8Array.of(OP.ONE + value - 1);
  const bytes: number[] = [];
  for (let rest = value; rest > 0; rest = Math.floor(rest / 256)) bytes.push(rest % 256);
  if ((bytes.at(-1) ?? 0) >= 0x80) bytes.push(0);
  return pushOf(Uint8Array.from(bytes));
}
