import { verify } from "@agntn/curves/ed25519";
import { base58 } from "@agntn/encodings/base58";
import { Reader } from "./reader.ts";
import { transferOf, type Transfer } from "./transfer.ts";

/** The fee payer comes first among the writable signers. */
export interface MessageHeader {
  readonly numRequiredSignatures: number;
  readonly numReadonlySignedAccounts: number;
  readonly numReadonlyUnsignedAccounts: number;
}

/** A lookup gives a slot, not the key stored there. */
export type Account =
  | { readonly publicKey: string; readonly writable: boolean }
  | {
      readonly publicKey: null;
      readonly lookupTable: string;
      readonly lookupIndex: number;
      readonly writable: boolean;
    };

/** The signer and signature in base58, in wire order. */
export interface Signer {
  readonly publicKey: string;
  readonly signature: string;
  readonly valid: boolean;
}

/** Both kinds of index refer to the transaction's accounts. */
export interface Instruction {
  readonly programIdIndex: number;
  readonly programId: string;
  readonly accountIndexes: readonly number[];
  readonly dataHex: string;
  readonly transfer?: Transfer;
}

/** A legacy or v0 transaction, without a trip to a node. */
export interface Transaction {
  readonly version: "legacy" | 0;
  readonly header: MessageHeader;
  readonly signers: readonly Signer[];
  readonly accounts: readonly Account[];
  readonly recentBlockhash: string;
  readonly instructions: readonly Instruction[];
}

function readHeader(
  reader: Readonly<Reader>,
  signatureCount: number,
): Pick<Transaction, "version" | "header"> {
  const first = reader.byte();
  if (first > 0x80) throw new RangeError(`Unsupported Solana message version ${first & 0x7f}`);
  const version = first === 0x80 ? 0 : "legacy";
  const numRequiredSignatures = version === 0 ? reader.byte() : first;
  const numReadonlySignedAccounts = reader.byte();
  const numReadonlyUnsignedAccounts = reader.byte();
  if (numRequiredSignatures !== signatureCount) {
    throw new RangeError("Signature count disagrees with the Solana message header");
  }
  if (numReadonlySignedAccounts >= numRequiredSignatures) {
    throw new RangeError("A Solana transaction needs a writable fee payer");
  }
  return {
    version,
    header: { numRequiredSignatures, numReadonlySignedAccounts, numReadonlyUnsignedAccounts },
  };
}

function staticAccounts(keys: readonly Uint8Array[], header: MessageHeader): Account[] {
  const { numRequiredSignatures, numReadonlySignedAccounts, numReadonlyUnsignedAccounts } = header;
  if (numRequiredSignatures + numReadonlyUnsignedAccounts > keys.length) {
    throw new RangeError("Solana message header calls for more accounts than it lists");
  }
  return keys.map((key, index) => ({
    publicKey: base58.encode(key),
    writable:
      index < numRequiredSignatures
        ? index < numRequiredSignatures - numReadonlySignedAccounts
        : index < keys.length - numReadonlyUnsignedAccounts,
  }));
}

function lookupAccounts(reader: Readonly<Reader>, staticCount: number): Account[] {
  const writable: Account[] = [];
  const readonly: Account[] = [];
  const count = reader.length();
  for (let i = 0; i < count; i++) {
    const lookupTable = base58.encode(reader.take(32));
    const writes = reader.bytes();
    const reads = reader.bytes();
    if (writes.length + reads.length === 0) throw new RangeError("Empty Solana address lookup");
    if (staticCount + writable.length + readonly.length + writes.length + reads.length > 256) {
      throw new RangeError("Solana account indexes can address at most 256 accounts");
    }
    for (const lookupIndex of writes) {
      writable.push({ publicKey: null, lookupTable, lookupIndex, writable: true });
    }
    for (const lookupIndex of reads) {
      readonly.push({ publicKey: null, lookupTable, lookupIndex, writable: false });
    }
  }
  /* All tables contribute writable keys before any read-only key. */
  return writable.concat(readonly);
}

interface CompiledInstruction {
  readonly programIdIndex: number;
  readonly accountIndexes: readonly number[];
  readonly data: Uint8Array;
}

function instructionOf(compiled: CompiledInstruction, accounts: readonly Account[]): Instruction {
  const { programIdIndex, accountIndexes, data } = compiled;
  const programId = accounts[programIdIndex]?.publicKey;
  if (programIdIndex === 0 || !programId) {
    throw new RangeError(
      `Program index ${programIdIndex} must name a static account other than the payer`,
    );
  }
  for (const index of accountIndexes) {
    if (index >= accounts.length) throw new RangeError(`No Solana account at index ${index}`);
  }
  const transfer = transferOf(programId, compiled);
  return {
    programIdIndex,
    programId,
    accountIndexes,
    dataHex: data.toHex(),
    ...(transfer && { transfer }),
  };
}

/**
 * Checks each signature against the original message, version prefix included.
 * @param transaction - Solana transaction in base64 or hex, 0x optional
 * @returns {Transaction} Signers, indexed accounts and instructions in wire order
 * @throws {TypeError} When the input isn't transaction text
 * @throws {RangeError} When the packet, header or indexes are malformed
 */
export function decode(transaction: string): Transaction {
  const reader = new Reader(transaction);
  const signatures = reader.vector(() => reader.take(64));
  const message = reader.remaining;
  const { version, header } = readHeader(reader, signatures.length);
  const keys = reader.vector(() => reader.take(32));
  const accounts = staticAccounts(keys, header);
  const recentBlockhash = base58.encode(reader.take(32));
  const compiled = reader.vector(() => ({
    programIdIndex: reader.byte(),
    accountIndexes: [...reader.bytes()],
    data: reader.bytes(),
  }));
  if (version === 0) accounts.push(...lookupAccounts(reader, keys.length));
  if (reader.remaining.length !== 0)
    throw new RangeError("Trailing bytes after Solana transaction");
  const instructions = compiled.map((entry) => instructionOf(entry, accounts));
  const messageHex = message.toHex();
  const signers = signatures.map((signature, index) => ({
    publicKey: accounts[index]!.publicKey!,
    signature: base58.encode(signature),
    valid: verify(signature.toHex(), {
      message: messageHex,
      publicKey: keys[index]!.toHex(),
      zip215: false,
    }),
  }));
  return { version, header, signers, accounts, recentBlockhash, instructions };
}
