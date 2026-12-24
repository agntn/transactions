import { concatBytes } from "../core/bytes.ts";
import { OP } from "./opcodes.ts";

/** The output scripts that have an address, under the names `@agntn/chains` gives them. */
export type OutputKind = "p2pkh" | "p2sh" | "p2wpkh" | "p2wsh" | "p2tr";

/** What an output pays to: a template and the hash, witness program or key inside it. */
export interface OutputTemplate {
  readonly kind: OutputKind;
  readonly payload: Uint8Array;
}

/** The bytes around a payload. `head` ends in the push opcode, which is the payload's length. */
interface Frame {
  readonly kind: OutputKind;
  readonly head: readonly number[];
  readonly tail: readonly number[];
}

const FRAMES: Readonly<Record<OutputKind, Frame>> = {
  p2pkh: {
    kind: "p2pkh",
    head: [OP.DUP, OP.HASH160, 20],
    tail: [OP.EQUALVERIFY, OP.CHECKSIG],
  },
  p2sh: { kind: "p2sh", head: [OP.HASH160, 20], tail: [OP.EQUAL] },
  p2wpkh: { kind: "p2wpkh", head: [0, 20], tail: [] },
  p2wsh: { kind: "p2wsh", head: [0, 32], tail: [] },
  p2tr: { kind: "p2tr", head: [OP.ONE, 32], tail: [] },
};

/**
 * Writes the script of an output, the scriptPubKey.
 * @param template - What it pays to
 * @returns {Uint8Array} The script
 */
export function templateScript(template: OutputTemplate): Uint8Array {
  const { head, tail } = FRAMES[template.kind];
  return concatBytes([Uint8Array.from(head), template.payload, Uint8Array.from(tail)]);
}

/**
 * Reads a script back into its template.
 * @param script - Output script, or a redeem script that nests a witness program
 * @returns {OutputTemplate | undefined} The template, undefined for any other script
 */
export function readTemplate(script: Uint8Array): OutputTemplate | undefined {
  const frame = Object.values(FRAMES).find(({ head, tail }) => {
    const end = script.length - tail.length;
    return (
      end - head.length === head.at(-1) &&
      head.every((byte, index) => script[index] === byte) &&
      tail.every((byte, index) => script[end + index] === byte)
    );
  });
  if (frame === undefined) return undefined;
  const { kind, head, tail } = frame;
  return { kind, payload: script.subarray(head.length, script.length - tail.length) };
}
