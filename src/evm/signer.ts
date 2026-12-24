import { recoverPublicKey } from "@agntn/curves/secp256k1";
import { rlp, type RlpInput, type RlpItem } from "@agntn/encodings/rlp";
import { keccak256 } from "@agntn/hashes/keccak";
import { bytesToNumber, concatBytes, scalarHex } from "../core/bytes.ts";
import { evmAddress } from "./address.ts";

/** A signed transaction as `eth_getTransactionByHash` returns it, quantities and data as 0x hex. */
export interface TransactionJson {
  /** EIP-2718 type, `0x0` for legacy. A node older than typed transactions leaves it out. */
  readonly type?: string;
  readonly chainId?: string;
  readonly nonce: string;
  readonly gasPrice?: string;
  readonly maxPriorityFeePerGas?: string;
  readonly maxFeePerGas?: string;
  readonly gas: string;
  /** Recipient, `null` for a contract creation. */
  readonly to?: string | null;
  readonly value: string;
  readonly input: string;
  readonly accessList?: readonly Readonly<AccessListEntry>[];
  readonly v?: string;
  readonly yParity?: string;
  readonly r: string;
  readonly s: string;
  /** Checked against the rebuilt transaction when present. */
  readonly hash?: string;
  /** Checked against the recovered address when present. */
  readonly from?: string;
}

/** One EIP-2930 access list entry. */
export interface AccessListEntry {
  readonly address: string;
  readonly storageKeys: readonly string[];
}

/** Who signed an EVM transaction, with the r, s and z of the signature. */
export interface TransactionSigner {
  /** EIP-2718 type, 0 for legacy. Not `type`, which names the scheme of a signature. */
  readonly transactionType: 0 | 1 | 2;
  /** Absent only for a legacy transaction signed without EIP-155. */
  readonly chainId?: bigint;
  /** Transaction hash, 0x and 64 hex digits. */
  readonly hash: string;
  readonly r: string;
  readonly s: string;
  /** The digest the signature signs: keccak256 of the unsigned transaction, 64 hex digits. */
  readonly z: string;
  /** Uncompressed SEC1 public key as hex. */
  readonly publicKey: string;
  /** EIP-55 address. */
  readonly address: string;
}

/** A decoded RLP item, read only. */
type ReadItem = Uint8Array | readonly ReadItem[];

/** What `v` or `yParity` tells: the chain signed for and the recovery bit. */
interface SignatureParity {
  readonly chainId?: bigint;
  readonly recovery: 0 | 1;
}

/** A transaction split into what was signed and the signature over it. */
interface SignedPayload extends SignatureParity {
  readonly type: 0 | 1 | 2;
  /** Every field before the signature, in RLP order. */
  readonly fields: readonly RlpInput[];
  readonly r: bigint;
  readonly s: bigint;
}

/** JSON names of the fields before the signature, in RLP order, per type. */
const LAYOUTS = {
  0: ["nonce", "gasPrice", "gas", "to", "value", "input"],
  1: ["chainId", "nonce", "gasPrice", "gas", "to", "value", "input", "accessList"],
  2: [
    "chainId",
    "nonce",
    "maxPriorityFeePerGas",
    "maxFeePerGas",
    "gas",
    "to",
    "value",
    "input",
    "accessList",
  ],
} as const;
type FieldName = (typeof LAYOUTS)[keyof typeof LAYOUTS][number];

const RAW = /^(?:0x)?(?:[0-9a-f]{2})+$/iu;
const QUANTITY = /^0x[0-9a-f]{1,64}$/iu;
const DATA = /^0x(?:[0-9a-f]{2})*$/iu;
const UNSUPPORTED_TYPES: Readonly<Record<string, string>> = {
  3: "Type 3 blob transactions are not supported yet",
  4: "Type 4 set code transactions are not supported yet",
};

/**
 * Names a typed transaction prefix this module does not read.
 * @param type - The first byte
 * @returns {string} The refusal
 */
function unsupportedType(type: bigint): string {
  return (
    UNSUPPORTED_TYPES[type.toString()] ??
    `Transaction type 0x${type.toString(16).padStart(2, "0")} is not an EVM transaction this reads`
  );
}

/**
 * Splits `v` of a legacy transaction into the chain id and the recovery bit.
 * @param v - chainId * 2 + 35 or 36 under EIP-155, 27 or 28 without it
 * @returns {SignatureParity} The bit, with the chain id under EIP-155
 */
function splitLegacyV(v: bigint): SignatureParity {
  if (v === 27n || v === 28n) return { recovery: v === 27n ? 0 : 1 };
  if (v < 35n) throw new RangeError("v must be 27, 28, or chainId * 2 + 35 or 36");
  return { chainId: (v - 35n) / 2n, recovery: (v - 35n) % 2n === 0n ? 0 : 1 };
}

/**
 * Reads the recovery bit of a typed transaction.
 * @param value - yParity
 * @param name - The field it came from, for the error
 * @returns {0 | 1} The bit
 */
function parity(value: bigint, name = "yParity"): 0 | 1 {
  if (value !== 0n && value !== 1n) throw new RangeError(`${name} must be 0 or 1`);
  return value === 0n ? 0 : 1;
}

/**
 * Reads one RLP field that has to be bytes, not a list.
 * @param item - The decoded field
 * @param position - Its place, for the error
 * @returns {Uint8Array} The bytes
 */
function bytesField(item: ReadItem | undefined, position: number): Uint8Array {
  if (!(item instanceof Uint8Array)) {
    throw new TypeError(`Transaction field ${position} must be bytes, not a list`);
  }
  return item;
}

/**
 * Reads one RLP field that holds an integer, by the rules a node applies.
 * @param item - The decoded field
 * @param position - Its place, for the error
 * @returns {bigint} The value
 * @throws {RangeError} When it has leading zeros or takes more than 32 bytes
 */
function integerField(item: ReadItem | undefined, position: number): bigint {
  const bytes = bytesField(item, position);
  if (bytes.length > 32) throw new RangeError(`Transaction field ${position} exceeds 32 bytes`);
  if (bytes[0] === 0) throw new RangeError(`Transaction field ${position} has leading zeros`);
  return bytesToNumber(bytes);
}

/**
 * Tells an EIP-2930 access list from any other RLP item.
 * @param item - The decoded field
 * @returns {boolean} Whether it lists 20 byte addresses, each with its 32 byte storage keys
 */
function isAccessList(item: ReadItem | undefined): boolean {
  if (item === undefined || item instanceof Uint8Array) return false;
  return item.every((entry) => {
    if (entry instanceof Uint8Array || entry.length !== 2) return false;
    const [address, keys = []] = entry;
    if (!(address instanceof Uint8Array) || keys instanceof Uint8Array) return false;
    return (
      address.length === 20 && keys.every((key) => key instanceof Uint8Array && key.length === 32)
    );
  });
}

/**
 * Checks one field before the signature by the rules a node applies.
 * @param name - The field
 * @param field - The decoded item and its place, for the error
 * @throws {TypeError} When bytes stand for a list or the other way around
 * @throws {RangeError} When an integer or the recipient has the wrong size
 */
function checkField(
  name: FieldName,
  field: { readonly item: ReadItem | undefined; readonly position: number },
): void {
  const { item, position } = field;
  switch (name) {
    case "accessList":
      if (isAccessList(item)) return;
      throw new TypeError("Access list must be a list of [address, [storage key, ...]] pairs");
    case "to": {
      const { length } = bytesField(item, position);
      if (length === 0 || length === 20) return;
      throw new RangeError("to must be 20 bytes, or none for a contract creation");
    }
    case "input":
      bytesField(item, position);
      return;
    default:
      integerField(item, position);
  }
}

/**
 * Checks the number and shape of the fields before the signature.
 * @param items - The decoded fields
 * @param type - The transaction type
 * @returns {readonly ReadItem[]} The same fields
 */
function payloadFields(items: readonly ReadItem[], type: 0 | 1 | 2): readonly ReadItem[] {
  const layout: readonly FieldName[] = LAYOUTS[type];
  if (items.length !== layout.length + 3) {
    throw new RangeError(
      `A type ${type} transaction has ${layout.length + 3} fields, this one has ${items.length}`,
    );
  }
  for (const [position, name] of layout.entries()) {
    checkField(name, { item: items[position], position });
  }
  return items.slice(0, layout.length);
}

/**
 * Decodes the RLP list of a transaction body.
 * @param bytes - The body
 * @returns {readonly RlpItem[]} Its fields
 */
function decodeList(bytes: Uint8Array): readonly RlpItem[] {
  let item: RlpItem;
  try {
    item = rlp.decode(bytes);
  } catch (error) {
    throw new RangeError(
      `Transaction is not canonical RLP: ${error instanceof Error ? error.message : "unreadable"}`,
      { cause: error },
    );
  }
  if (item instanceof Uint8Array) throw new TypeError("Transaction must be an RLP list");
  return item;
}

/**
 * Splits a raw transaction body: the signed fields, then v or yParity, r and s.
 * @param type - The transaction type
 * @param body - The RLP list, after the type byte of a typed transaction
 * @returns {SignedPayload} Its parts
 */
function rlpPayload(type: 0 | 1 | 2, body: Uint8Array): SignedPayload {
  const items = decodeList(body);
  const fields = payloadFields(items, type);
  const at = fields.length;
  const v = integerField(items[at], at);
  const { chainId, recovery } =
    type === 0 ? splitLegacyV(v) : { chainId: integerField(items[0], 0), recovery: parity(v) };
  const r = integerField(items[at + 1], at + 1);
  return { type, fields, chainId, recovery, r, s: integerField(items[at + 2], at + 2) };
}

/**
 * Splits a raw transaction by the EIP-2718 envelope.
 * @param bytes - The raw transaction
 * @returns {SignedPayload} Its parts
 */
function rawPayload(bytes: Uint8Array): SignedPayload {
  const [first = 0] = bytes;
  if (first >= 0xc0) return rlpPayload(0, bytes);
  if (first === 1 || first === 2) return rlpPayload(first, bytes.subarray(1));
  if (first >= 0x80) throw new TypeError("Transaction must be an RLP list or a typed envelope");
  throw new RangeError(unsupportedType(BigInt(first)));
}

/**
 * Reads a JSON quantity.
 * @param value - 0x hex
 * @param name - The field, for the error
 * @returns {bigint} The integer
 */
function quantity(value: unknown, name: string): bigint {
  if (typeof value !== "string" || !QUANTITY.test(value)) {
    throw new TypeError(`${name} must be a 0x hex quantity of at most 32 bytes`);
  }
  return BigInt(value);
}

/**
 * Reads JSON data, optionally of a fixed length.
 * @param value - 0x hex
 * @param field - Its name, for the error, and the byte length it must have
 * @returns {Uint8Array} The bytes
 */
function data(
  value: unknown,
  field: { readonly name: string; readonly length?: number },
): Uint8Array {
  const { name, length } = field;
  if (typeof value !== "string" || !DATA.test(value)) {
    throw new TypeError(`${name} must be 0x hex bytes`);
  }
  const bytes = Uint8Array.fromHex(value.slice(2));
  if (length !== undefined && bytes.length !== length) {
    throw new RangeError(`${name} must be ${length} bytes`);
  }
  return bytes;
}

/**
 * Reads the recipient, empty for a contract creation.
 * @param value - Address or null
 * @returns {Uint8Array} 20 bytes, or none
 */
function recipient(value: unknown): Uint8Array {
  return value === null || value === undefined
    ? new Uint8Array()
    : data(value, { name: "to", length: 20 });
}

/**
 * Reads an EIP-2930 access list into its RLP shape.
 * @param value - The JSON list
 * @returns {RlpInput} `[[address, [key, ...]], ...]`
 */
function accessList(value: unknown): RlpInput {
  if (!Array.isArray(value)) throw new TypeError("accessList must be an array");
  return value.map((entry: unknown, position): RlpInput => {
    if (typeof entry !== "object" || entry === null) {
      throw new TypeError(`accessList[${position}] must be an object`);
    }
    const { address, storageKeys } = entry as Partial<AccessListEntry>;
    const name = `accessList[${position}].storageKeys`;
    if (!Array.isArray(storageKeys)) throw new TypeError(`${name} must be an array`);
    return [
      data(address, { name: `accessList[${position}].address`, length: 20 }),
      storageKeys.map((key: unknown) => data(key, { name, length: 32 })),
    ];
  });
}

/**
 * Reads the JSON type field.
 * @param value - `0x0`, `0x1`, `0x2`, or absent for legacy
 * @returns {0 | 1 | 2} The type
 */
function jsonType(value: unknown): 0 | 1 | 2 {
  if (value === undefined) return 0;
  const type = quantity(value, "type");
  if (type === 0n) return 0;
  if (type === 1n) return 1;
  if (type === 2n) return 2;
  throw new RangeError(unsupportedType(type));
}

/**
 * Reads one JSON field into its RLP form.
 * @param json - The transaction
 * @param name - The field
 * @returns {RlpInput} Its value
 */
function jsonField(json: Readonly<TransactionJson>, name: FieldName): RlpInput {
  if (name === "to") return recipient(json.to);
  if (name === "input") return data(json.input, { name });
  if (name === "accessList") return accessList(json.accessList);
  return quantity(json[name], name);
}

/**
 * Reads the recovery bit of a typed JSON transaction, from `yParity` or the older `v`.
 * @param json - The transaction
 * @returns {0 | 1} The bit
 * @throws {RangeError} When both are there and disagree
 */
function typedParity(json: Readonly<TransactionJson>): 0 | 1 {
  const name = json.yParity === undefined ? "v" : "yParity";
  const bit = parity(quantity(json[name], name), name);
  if (json.v !== undefined && quantity(json.v, "v") !== BigInt(bit)) {
    throw new RangeError(`v disagrees with yParity, which is ${bit}`);
  }
  return bit;
}

/**
 * Reads the chain id and recovery bit a JSON transaction signs with.
 * @param json - The transaction
 * @param type - Its type
 * @returns {SignatureParity} The bit, with the chain id under EIP-155
 */
function jsonParity(json: Readonly<TransactionJson>, type: 0 | 1 | 2): SignatureParity {
  if (type !== 0) {
    return { chainId: quantity(json.chainId, "chainId"), recovery: typedParity(json) };
  }
  const split = splitLegacyV(quantity(json.v, "v"));
  if (
    split.chainId !== undefined &&
    json.chainId !== undefined &&
    quantity(json.chainId, "chainId") !== split.chainId
  ) {
    throw new RangeError(`chainId disagrees with v, which signs for chain ${split.chainId}`);
  }
  return split;
}

/**
 * Splits a JSON transaction.
 * @param json - The transaction
 * @returns {SignedPayload} Its parts
 */
function jsonPayload(json: Readonly<TransactionJson>): SignedPayload {
  const type = jsonType(json.type);
  const fields = LAYOUTS[type].map((name: FieldName) => jsonField(json, name));
  const { chainId, recovery } = jsonParity(json, type);
  return { type, fields, chainId, recovery, r: quantity(json.r, "r"), s: quantity(json.s, "s") };
}

/**
 * Prepends the EIP-2718 type byte to a typed transaction.
 * @param type - The transaction type
 * @param body - The RLP list
 * @returns {Uint8Array} The envelope, or the list itself for legacy
 */
function envelope(type: 0 | 1 | 2, body: Uint8Array): Uint8Array {
  return type === 0 ? body : concatBytes([Uint8Array.of(type), body]);
}

/**
 * The bytes the signer hashed: EIP-155 appends the chain id and two zeros to a legacy list.
 * @param payload - The transaction
 * @returns {Uint8Array} The unsigned transaction
 */
function unsignedBytes(payload: Readonly<SignedPayload>): Uint8Array {
  const { type, fields, chainId } = payload;
  const list = type === 0 && chainId !== undefined ? [...fields, chainId, 0n, 0n] : fields;
  return envelope(type, rlp.encode(list));
}

/**
 * The transaction as the network carries it.
 * @param payload - The transaction
 * @returns {Uint8Array} The signed transaction
 */
function signedBytes(payload: Readonly<SignedPayload>): Uint8Array {
  const { type, fields, chainId, recovery, r, s } = payload;
  const legacyV = chainId === undefined ? 27n : chainId * 2n + 35n;
  const v = BigInt(recovery) + (type === 0 ? legacyV : 0n);
  return envelope(type, rlp.encode([...fields, v, r, s]));
}

/**
 * Checks the hash and sender a JSON transaction states against what it rebuilds to.
 * @param json - The transaction
 * @param signer - What the rebuild gave
 */
function checkStated(json: Readonly<TransactionJson>, signer: Readonly<TransactionSigner>): void {
  if (json.hash !== undefined && String(json.hash).toLowerCase() !== signer.hash) {
    throw new RangeError(
      `The fields rebuild to ${signer.hash}, not the stated hash: a field is missing or altered`,
    );
  }
  if (json.from !== undefined && String(json.from).toLowerCase() !== signer.address.toLowerCase()) {
    throw new RangeError(`The signature recovers ${signer.address}, not the stated from`);
  }
}

/**
 * Recovers the key behind a signed payload and lays out the result.
 * @param payload - The transaction
 * @param signed - The transaction as the network carries it, which its hash is taken over
 * @returns {TransactionSigner} The signer
 * @throws {RangeError} When r or s is out of range or no key fits them
 */
function signerOf(payload: Readonly<SignedPayload>, signed: Uint8Array): TransactionSigner {
  const { type, chainId, recovery } = payload;
  const r = scalarHex(payload.r);
  const s = scalarHex(payload.s);
  const z = keccak256(unsignedBytes(payload)).toHex();
  const publicKey = recoverPublicKey(r + s, { digest: z, recovery, compressed: false });
  return {
    transactionType: type,
    ...(chainId === undefined ? {} : { chainId }),
    hash: `0x${keccak256(signed).toHex()}`,
    r,
    s,
    z,
    publicKey,
    address: evmAddress(publicKey),
  };
}

/**
 * Recovers who signed an EVM transaction: legacy, EIP-155, EIP-2930 (type 1) or EIP-1559
 * (type 2). Types 3 and 4 are refused. A JSON transaction is rebuilt and must match its own
 * `hash` and `from` when it states them.
 * @param transaction - Raw hex as `eth_getRawTransactionByHash` returns it, or the object
 *   `eth_getTransactionByHash` returns
 * @returns {TransactionSigner} The signer's key and address, with r, s and the digest z
 * @throws {TypeError} When the input is no transaction
 * @throws {RangeError} When a field is out of range, the type unsupported, or a stated field
 *   disagrees
 */
export function recoverSigner(transaction: string | Readonly<TransactionJson>): TransactionSigner {
  if (typeof transaction === "string") {
    if (!RAW.test(transaction)) throw new TypeError("Transaction must be hex, 0x optional");
    const bytes = Uint8Array.fromHex(transaction.replace(/^0x/iu, ""));
    return signerOf(rawPayload(bytes), bytes);
  }
  if (typeof transaction !== "object" || transaction === null) {
    throw new TypeError("Transaction must be raw hex or the eth_getTransactionByHash object");
  }
  const payload = jsonPayload(transaction);
  const signer = signerOf(payload, signedBytes(payload));
  checkStated(transaction, signer);
  return signer;
}
