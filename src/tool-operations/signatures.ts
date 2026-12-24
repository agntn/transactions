import type { ToolResult } from "@agntn/tools";
import { extractSignatures, type InputSignature } from "../bitcoin/signatures.ts";
import { MAX_SPENT_SCRIPTS_HEX_LENGTH } from "../tool-contract.ts";

/** The input to read and the outputs it spends, as the schema lets them through. */
export interface SignaturesInput {
  readonly transaction: string;
  readonly index: number;
  readonly spent: readonly { readonly script: string; readonly value: number }[];
}

/** The signatures of one input. */
export interface SignaturesDetails {
  readonly index: number;
  readonly signatures: readonly InputSignature[];
}

const HASH_TYPE_NAMES: Readonly<Record<number, string>> = {
  1: "SIGHASH_ALL",
  2: "SIGHASH_NONE",
  3: "SIGHASH_SINGLE",
};

/**
 * Names the hash type of a signature. Only Taproot gives 0 a name.
 * @param signature - The signature
 * @returns {string} Its name, with |ANYONECANPAY when that bit is set, or the hex of an unknown one
 */
function hashTypeName(signature: InputSignature): string {
  const { type, hashType } = signature;
  if (type === "schnorr" && hashType === 0) return "SIGHASH_DEFAULT";
  const name = HASH_TYPE_NAMES[hashType & 0x7f];
  if (name === undefined) return `hash type 0x${hashType.toString(16).padStart(2, "0")}`;
  return (hashType & 0x80) === 0 ? name : `${name}|ANYONECANPAY`;
}

/**
 * Writes one signature as numbered lines.
 * @param signature - The signature
 * @param position - Its place in the input, from 1
 * @returns {string} Its lines
 */
function signatureText(signature: InputSignature, position: number): string {
  const { type, r, s, z, publicKey } = signature;
  return [
    `${position}. ${type} ${hashTypeName(signature)}`,
    `   r: ${r}`,
    `   s: ${s}`,
    `   z: ${z}`,
    `   key: ${publicKey ?? "none of the keys in the input or the spent script verifies it"}`,
  ].join("\n");
}

/**
 * Reads the signatures of one transaction input with the sighash each one signs.
 * @param input - Raw signed transaction, the input to read and the outputs it spends
 * @returns {ToolResult<SignaturesDetails>} r, s, z, hash type and key of each signature
 * @throws {RangeError} When the spent scripts are too long together
 */
export function extractInputSignatures(input: SignaturesInput): ToolResult<SignaturesDetails> {
  const { index } = input;
  const spent = input.spent.map(({ script, value }) => ({ script: script.trim(), value }));
  if (
    spent.reduce((total, { script }) => total + script.length, 0) > MAX_SPENT_SCRIPTS_HEX_LENGTH
  ) {
    throw new RangeError(
      `spent scripts together take at most ${MAX_SPENT_SCRIPTS_HEX_LENGTH} hex digits`,
    );
  }
  const signatures = extractSignatures(input.transaction.trim(), { index, spent });
  const heading = `Input ${index}: ${signatures.length} signature${signatures.length === 1 ? "" : "s"}`;
  const text =
    signatures.length === 0
      ? `Input ${index} carries no signature, or none this tool reads`
      : [
          heading,
          ...signatures.map((signature, position) => signatureText(signature, position + 1)),
        ].join("\n");
  return { content: [{ type: "text", text }], details: { index, signatures } };
}
