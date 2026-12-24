/** `@agntn/transactions/bitcoin`: Bitcoin transactions, their sighashes and their signatures. */

export { extractSignatures } from "./signatures.ts";
export type { InputSignature, SignatureExtractionOptions, SpentOutput } from "./signatures.ts";
export {
  legacySighash,
  segwitSighash,
  SIGHASH_ALL,
  SIGHASH_ANYONECANPAY,
  SIGHASH_DEFAULT,
  SIGHASH_NONE,
  SIGHASH_SINGLE,
  taprootSighash,
} from "./sighash.ts";
export type {
  LegacySighashOptions,
  SegwitSighashOptions,
  TaprootSighashOptions,
} from "./sighash.ts";
export { decode, decodeWitness, encode, encodeWitness, txid } from "./transaction.ts";
export type {
  EncodeOptions,
  Transaction,
  TransactionInput,
  TransactionOutput,
} from "./transaction.ts";
