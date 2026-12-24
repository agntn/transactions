import { verify as verifySchnorr } from "@agntn/curves/bip340";
import { convertPoint, recoverPublicKey, secp256k1 } from "@agntn/curves/secp256k1";
import { hash160 } from "@agntn/hashes/ripemd160";
import { sha256 } from "@agntn/hashes/sha2";
import { bytesToNumber, decodeHex, scalarHex } from "../core/bytes.ts";
import { OP, pushOf, scriptOperations, scriptPushes, withoutOperations } from "./opcodes.ts";
import { legacySighash, segwitSighash, taprootSighash } from "./sighash.ts";
import { readTemplate, templateScript } from "./templates.ts";
import {
  decode,
  type Transaction,
  type TransactionInput,
  type TransactionOutput,
} from "./transaction.ts";

/** The output an input spends: its script as hex and its value in satoshis. */
export interface SpentOutput {
  readonly script: string;
  readonly value: bigint | number;
}

/** One signature an input carries, with the digest it signs. */
export interface InputSignature {
  /** ECDSA for legacy and SegWit v0 inputs, Schnorr for a Taproot key path. */
  readonly type: "ecdsa" | "schnorr";
  /** r as 64 hex digits; for Schnorr the x coordinate of the nonce point R. */
  readonly r: string;
  readonly s: string;
  /** The sighash the signature signs, 64 hex digits. */
  readonly z: string;
  /** The hash type byte; 0 for a 64-byte Taproot signature, which implies `SIGHASH_ALL`. */
  readonly hashType: number;
  /**
   * The key the signature verifies under, SEC1 hex for ECDSA and x-only for Schnorr. Absent
   * when no key in the input or the spent script verifies it.
   */
  readonly publicKey?: string;
}

/** The input to read and the outputs it spends. */
export interface SignatureExtractionOptions {
  /** Input to read, from 0. */
  readonly index: number;
  /** Output this input spends, or one per input; Taproot needs all unless `ANYONECANPAY`. */
  readonly spent: readonly Readonly<SpentOutput>[];
}

/** The input being read, with the outputs that the sighash needs. */
interface Spend {
  readonly transaction: Transaction;
  readonly index: number;
  readonly input: TransactionInput;
  readonly spent: readonly TransactionOutput[];
  readonly output: TransactionOutput;
}

/** r, s and the hash type byte behind them, as a scriptSig or witness item carries them. */
interface EcdsaItem {
  /** 64 hex digits each. */
  readonly r: string;
  readonly s: string;
  readonly hashType: number;
}

/** A key that may have signed, as the input or script holds it and compressed to compare by. */
interface CandidateKey {
  readonly key: string;
  readonly compressed: string;
}

/** What the ECDSA signatures of an input are checked against. */
interface EcdsaRules {
  readonly keys: readonly CandidateKey[];
  /** The sighash of one signature item, given its hash type. */
  readonly digest: (signature: Uint8Array, hashType: number) => Uint8Array;
}

/** First byte BIP341 reserves for an annex, the last of two or more witness items. */
const ANNEX_TAG = 0x50;
const MAX_SATOSHIS = 0xffff_ffff_ffff_ffffn;

/** Most items consensus lets a stack hold. It keeps a hostile input from running for minutes. */
const MAX_STACK_ITEMS = 1000;

/** Prefixes of hybrid keys and the compressed prefix of the same parity of y. */
const HYBRID_PREFIXES: Readonly<Record<string, string>> = { "06": "02", "07": "03" };

const SIGNATURE_CHECKS: readonly number[] = [
  OP.CHECKSIG,
  OP.CHECKSIGVERIFY,
  OP.CHECKMULTISIG,
  OP.CHECKMULTISIGVERIFY,
];

/**
 * Reads a spent output the caller passed.
 * @param output - Script hex and value in satoshis
 * @param position - Its place in the list, for the error
 * @returns {TransactionOutput} The output
 * @throws {TypeError} When the script is no hex or the value no whole number of satoshis
 */
function readSpentOutput(output: Readonly<SpentOutput>, position: number): TransactionOutput {
  const script = decodeHex(output.script, `Spent output ${position} script`);
  const { value } = output;
  const amount = typeof value === "number" && Number.isSafeInteger(value) ? BigInt(value) : value;
  if (typeof amount !== "bigint" || amount < 0n || amount > MAX_SATOSHIS) {
    throw new TypeError(`Spent output ${position} value must be a whole number of satoshis`);
  }
  return { script, value: amount };
}

/**
 * Reads the transaction and picks the input and the output it spends.
 * @param transaction - Raw transaction hex
 * @param options - Input to read and the output it spends, or one per input in order
 * @returns {Spend} The input with its spent outputs
 * @throws {RangeError} When the index or the number of spent outputs does not fit the transaction
 */
function readSpend(transaction: string, options: SignatureExtractionOptions): Spend {
  const { index, spent } = options;
  const decoded = decode(transaction);
  const { length } = decoded.inputs;
  const input = Number.isSafeInteger(index) ? decoded.inputs[index] : undefined;
  if (input === undefined) {
    throw new RangeError(`Index must be an input of the transaction, 0 to ${length - 1}`);
  }
  const outputs = spent.map((output, position) => readSpentOutput(output, position));
  const output = outputs.length === length ? outputs[index] : outputs[0];
  if (output === undefined || (outputs.length !== 1 && outputs.length !== length)) {
    throw new RangeError(
      `Pass the output input ${index} spends, or one spent output for each of the ${length} inputs in order`,
    );
  }
  return { transaction: decoded, index, input, spent: outputs, output };
}

/**
 * Skips the sequence tag and its length, which Core's lax parser never checks.
 * @param der - DER signature
 * @returns {number | undefined} Offset of the first integer, or undefined
 */
function sequenceBody(der: Uint8Array): number | undefined {
  const length = der[1] ?? 0;
  const start = 2 + (length & 0x80 ? length - 0x80 : 0);
  return der[0] === 0x30 && start <= der.length ? start : undefined;
}

/**
 * Reads one DER integer as unsigned, its length in short or long form.
 * @param der - DER signature
 * @param offset - Position of its 0x02 tag
 * @returns {[bigint, number] | undefined} The value and the offset after it, or undefined
 */
function readDerInteger(der: Uint8Array, offset: number): [bigint, number] | undefined {
  const first = der[offset + 1] ?? 0;
  let start = offset + 2;
  let length = first;
  if (first & 0x80) {
    const octets = der.subarray(start, start + first - 0x80);
    start += first - 0x80;
    const zeros = octets.findIndex((octet) => octet !== 0);
    const significant = zeros === -1 ? octets.subarray(octets.length) : octets.subarray(zeros);
    if (start > der.length || significant.length > 3) return undefined;
    length = significant.reduce((total, octet) => total * 256 + octet, 0);
  }
  const end = start + length;
  if (der[offset] !== 0x02 || length === 0 || end > der.length) return undefined;
  return [bytesToNumber(der.subarray(start, end)), end];
}

/**
 * Tells a pushed item that holds an ECDSA signature and its hash type byte. Reads DER as loosely
 * as Core's lax parser, which still takes signatures from before BIP66.
 * @param item - Pushed bytes
 * @returns {EcdsaItem | undefined} Its parts, or undefined
 */
function readEcdsa(item: Uint8Array): EcdsaItem | undefined {
  if (item.length < 9) return undefined;
  const der = item.subarray(0, -1);
  const start = sequenceBody(der);
  const r = start === undefined ? undefined : readDerInteger(der, start);
  const s = r === undefined ? undefined : readDerInteger(der, r[1]);
  if (r === undefined || s === undefined) return undefined;
  if ([r[0], s[0]].some((scalar) => scalar === 0n || scalar >= secp256k1.n)) return undefined;
  return { r: scalarHex(r[0]), s: scalarHex(s[0]), hashType: item.at(-1) ?? 0 };
}

/**
 * Compresses a key to compare it by. Consensus also takes the hybrid form, an uncompressed key
 * under 06 or 07 by the parity of y, which only relay policy bans.
 * @param key - Key as hex
 * @returns {string | undefined} The compressed key, undefined when the bytes are no point
 */
function compressKey(key: string): string | undefined {
  const prefix = HYBRID_PREFIXES[key.slice(0, 2)];
  try {
    const compressed = convertPoint(prefix === undefined ? key : `04${key.slice(2)}`);
    return prefix === undefined || compressed.startsWith(prefix) ? compressed : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Keeps the pushed items that read as SEC1 public keys, each once.
 * @param items - Pushed bytes
 * @returns {CandidateKey[]} The keys in order
 */
function candidateKeys(items: readonly Uint8Array[]): CandidateKey[] {
  const sized = items.filter(({ length }) => length === 33 || length === 65);
  return [...new Set(sized.map((item) => item.toHex()))].flatMap((key) => {
    const compressed = compressKey(key);
    return compressed === undefined ? [] : [{ key, compressed }];
  });
}

/**
 * Keeps the digest of each hash type, since signatures share it and a large transaction takes
 * milliseconds to hash.
 * @param digest - Hashes for one hash type
 * @returns {(hashType: number) => Uint8Array} The same digests, each hashed once
 */
function perHashType(digest: (hashType: number) => Uint8Array): (hashType: number) => Uint8Array {
  const digests = new Map<number, Uint8Array>();
  return (hashType) => {
    const known = digests.get(hashType) ?? digest(hashType);
    digests.set(hashType, known);
    return known;
  };
}

/**
 * Finds the key a signature verifies under. It recovers the few keys that fit the signature and
 * looks them up, so a long list of keys costs no more than a short one.
 * @param signature - r and s as 128 hex digits
 * @param signed - The digest and the keys that may have signed it
 * @returns {string | undefined} The first such key as the script holds it, or undefined
 */
function signingKey(
  signature: string,
  signed: { readonly digest: string; readonly keys: readonly CandidateKey[] },
): string | undefined {
  const { digest, keys } = signed;
  if (keys.length === 0) return undefined;
  const fitting = [0, 1, 2, 3].flatMap((recovery) => {
    try {
      return [recoverPublicKey(signature, { digest, recovery })];
    } catch {
      return [];
    }
  });
  return keys.find(({ compressed }) => fitting.includes(compressed))?.key;
}

/**
 * Reads every ECDSA signature among the items, with its sighash and the key it verifies under.
 * @param items - Pushed items of the scriptSig or witness
 * @param rules - Candidate keys and how to hash for each signature
 * @returns {InputSignature[]} The signatures in item order
 * @throws {RangeError} When there are more items than consensus lets a stack hold
 */
function ecdsaSignatures(items: readonly Uint8Array[], rules: EcdsaRules): InputSignature[] {
  if (items.length > MAX_STACK_ITEMS) {
    throw new RangeError(
      `The input pushes ${items.length} items, over the ${MAX_STACK_ITEMS} consensus lets a stack hold`,
    );
  }
  return items.flatMap((item) => {
    const parts = readEcdsa(item);
    if (parts === undefined) return [];
    const { r, s, hashType } = parts;
    const z = rules.digest(item, hashType).toHex();
    const publicKey = signingKey(r + s, { digest: z, keys: rules.keys });
    return [
      { type: "ecdsa", r, s, z, hashType, ...(publicKey === undefined ? {} : { publicKey }) },
    ];
  });
}

/**
 * Refuses a script whose signed part depends on which `OP_CODESEPARATOR` runs last.
 * @param scriptCode - Script code
 * @throws {RangeError} When one is there
 */
function assertNoCodeSeparator(scriptCode: Uint8Array): void {
  if (scriptOperations(scriptCode).some(({ opcode }) => opcode === OP.CODESEPARATOR)) {
    throw new RangeError(
      "The script holds OP_CODESEPARATOR, so the signed part depends on execution, which is not run here",
    );
  }
}

/**
 * Refuses a scriptSig that checks signatures itself. Those sign the scriptSig, the pushed ones
 * may sign the spent script, and only execution tells which is which.
 * @param scriptSig - Input script
 * @throws {RangeError} When it holds an opcode that checks a signature
 */
function assertNoCheckInScriptSig(scriptSig: Uint8Array): void {
  if (scriptOperations(scriptSig).some(({ opcode }) => SIGNATURE_CHECKS.includes(opcode))) {
    throw new RangeError(
      "The scriptSig checks signatures itself, so the signed part depends on execution, which is not run here",
    );
  }
}

/**
 * Refuses a signature pushed inside a script with `OP_CHECKMULTISIG`: `FindAndDelete` drops the
 * operands it takes, and only execution tells which items those are.
 * @param scriptCode - Script code
 * @param pushes - Signature pushes as hex
 * @throws {RangeError} When one sits there
 */
function assertNoSignatureBesideMultisig(scriptCode: Uint8Array, pushes: readonly string[]): void {
  const operations = scriptOperations(scriptCode);
  const multisig = operations.some(
    ({ opcode }) => opcode === OP.CHECKMULTISIG || opcode === OP.CHECKMULTISIGVERIFY,
  );
  if (!multisig) return;
  const held = new Set(operations.map(({ bytes }) => bytes.toHex()));
  if (pushes.some((push) => held.has(push))) {
    throw new RangeError(
      "A signature sits in a script with OP_CHECKMULTISIG, so which items it deletes depends on execution, which is not run here",
    );
  }
}

/**
 * Reads a legacy spend: P2PKH, P2PK, bare multisig or a P2SH redeem script. Each signature signs
 * the script code without its own push, as `FindAndDelete` leaves it for `OP_CHECKSIG`.
 * @param spend - The input
 * @param script - Script the signatures commit to and the pushed items that may hold them
 * @returns {InputSignature[]} The signatures
 * @throws {RangeError} When the script holds `OP_CODESEPARATOR` or a signature beside
 *   `OP_CHECKMULTISIG`, or the scriptSig checks signatures itself
 */
function legacySignatures(
  spend: Readonly<Spend>,
  script: { readonly scriptCode: Uint8Array; readonly items: readonly Uint8Array[] },
): InputSignature[] {
  const { transaction, index, input } = spend;
  const { scriptCode, items } = script;
  assertNoCheckInScriptSig(input.scriptSig);
  assertNoCodeSeparator(scriptCode);
  assertNoSignatureBesideMultisig(
    scriptCode,
    items.filter((item) => readEcdsa(item) !== undefined).map((item) => pushOf(item).toHex()),
  );
  const held = new Set(scriptOperations(scriptCode).map(({ bytes }) => bytes.toHex()));
  const wholeCode = perHashType((hashType) =>
    legacySighash(transaction, { index, scriptCode, hashType }),
  );
  return ecdsaSignatures(items, {
    keys: candidateKeys([...scriptPushes(input.scriptSig), ...scriptPushes(scriptCode)]),
    digest: (signature, hashType) => {
      const push = pushOf(signature).toHex();
      if (!held.has(push)) return wholeCode(hashType);
      const signed = withoutOperations(scriptCode, ({ bytes }) => bytes.toHex() === push);
      return legacySighash(transaction, { index, scriptCode: signed, hashType });
    },
  });
}

/**
 * Reads a P2WPKH or P2WSH spend, native or nested in P2SH.
 * @param spend - The input
 * @param program - Version 0 witness program, 20 or 32 bytes
 * @returns {InputSignature[]} The signatures
 * @throws {RangeError} When a P2WSH witness script does not hash to the program
 */
function witnessSignatures(spend: Readonly<Spend>, program: Uint8Array): InputSignature[] {
  const { transaction, index, input, output } = spend;
  const digest = (scriptCode: Uint8Array): EcdsaRules["digest"] => {
    const hashed = perHashType((hashType) =>
      segwitSighash(transaction, { index, scriptCode, amount: output.value, hashType }),
    );
    return (_signature, hashType) => hashed(hashType);
  };
  if (program.length === 20) {
    const scriptCode = templateScript({ kind: "p2pkh", payload: program });
    return ecdsaSignatures(input.witness, {
      keys: candidateKeys(input.witness),
      digest: digest(scriptCode),
    });
  }
  const witnessScript = input.witness.at(-1);
  if (witnessScript === undefined) return [];
  if (sha256(witnessScript).toHex() !== program.toHex()) {
    throw new RangeError("The last witness item does not hash to the P2WSH program");
  }
  assertNoCodeSeparator(witnessScript);
  const items = input.witness.slice(0, -1);
  return ecdsaSignatures(items, {
    keys: candidateKeys([...items, ...scriptPushes(witnessScript)]),
    digest: digest(witnessScript),
  });
}

/**
 * Reads a P2SH spend: the last push is the redeem script.
 * @param spend - The input
 * @param scriptHash - HASH160 the output pays to
 * @returns {InputSignature[]} The signatures, none while the scriptSig is empty
 * @throws {RangeError} When the last push does not hash to the output
 */
function scriptHashSignatures(spend: Readonly<Spend>, scriptHash: Uint8Array): InputSignature[] {
  const pushes = scriptOperations(spend.input.scriptSig).flatMap(({ data }) =>
    data === undefined ? [] : [data],
  );
  const redeem = pushes.at(-1);
  if (redeem === undefined) return [];
  if (hash160(redeem).toHex() !== scriptHash.toHex()) {
    throw new RangeError("The last scriptSig push does not hash to the P2SH output");
  }
  const nested = readTemplate(redeem);
  if (nested?.kind === "p2wpkh" || nested?.kind === "p2wsh") {
    return witnessSignatures(spend, nested.payload);
  }
  return legacySignatures(spend, { scriptCode: redeem, items: pushes.slice(0, -1) });
}

/**
 * Reads the hash type of a Schnorr signature: implied by 64 bytes, a trailing byte on 65.
 * @param signature - Key path signature
 * @returns {number} The hash type
 * @throws {RangeError} When the length is off or 65 bytes end in 0
 */
function taprootHashType(signature: Uint8Array): number {
  if (signature.length === 64) return 0;
  const hashType = signature.length === 65 ? (signature[64] ?? 0) : 0;
  if (hashType === 0) {
    throw new RangeError("A Taproot signature takes 64 bytes, or 65 with a hash type other than 0");
  }
  return hashType;
}

/**
 * Reads a Taproot key path spend.
 * @param spend - The input
 * @param outputKey - x-only output key from the spent script
 * @returns {InputSignature[]} The one signature
 * @throws {RangeError} When the witness is a script path or the signature is malformed
 */
function taprootSignatures(spend: Readonly<Spend>, outputKey: Uint8Array): InputSignature[] {
  const { transaction, index, spent, input } = spend;
  const { witness } = input;
  if (witness.length === 0) return [];
  const last = witness.at(-1);
  const annex = witness.length >= 2 && last?.[0] === ANNEX_TAG ? last : undefined;
  const [signature, ...rest] = annex === undefined ? witness : witness.slice(0, -1);
  if (signature === undefined || rest.length > 0) {
    throw new RangeError(
      "Only Taproot key path spends are read, and this witness is a script path",
    );
  }
  const hashType = taprootHashType(signature);
  const z = taprootSighash(transaction, { index, spent, hashType, annex }).toHex();
  const r = signature.subarray(0, 32).toHex();
  const s = signature.subarray(32, 64).toHex();
  const publicKey = outputKey.toHex();
  const verified = verifySchnorr(r + s, { message: z, publicKey });
  return [{ type: "schnorr", r, s, z, hashType, ...(verified ? { publicKey } : {}) }];
}

/**
 * Reads r, s and the sighash z of each signature on an input, by the rules its spent script picks.
 * @param transaction - Raw signed transaction hex, with or without witnesses
 * @param options - Input to read and the outputs it spends
 * @returns {InputSignature[]} Each signature in the order the input holds them, empty when none
 * @throws {TypeError} When a hex argument or a value is malformed
 * @throws {RangeError} When the transaction does not decode, the index or spent outputs do not
 *   fit it, the script hash does not match its script, the input pushes more items than consensus
 *   lets a stack hold, it is a Taproot script path, or only execution tells what is signed: a
 *   script with `OP_CODESEPARATOR` or with a signature beside `OP_CHECKMULTISIG`, or a scriptSig
 *   that checks signatures itself
 */
export function extractSignatures(
  transaction: string,
  options: SignatureExtractionOptions,
): InputSignature[] {
  const spend = readSpend(transaction, options);
  const { script } = spend.output;
  const template = readTemplate(script);
  switch (template?.kind) {
    case "p2tr":
      return taprootSignatures(spend, template.payload);
    case "p2wpkh":
    case "p2wsh":
      return witnessSignatures(spend, template.payload);
    case "p2sh":
      return scriptHashSignatures(spend, template.payload);
    default:
      return legacySignatures(spend, {
        scriptCode: script,
        items: scriptPushes(spend.input.scriptSig),
      });
  }
}
