import { convertPoint, multiplyGenerator } from "@agntn/curves/secp256k1";
import { HARDENED_OFFSET, HDKey } from "@agntn/keys/bip32";
import { decode as decodeWIF, type DecodedWIF } from "@agntn/keys/wif";
import type { Network } from "../address.ts";

/** Where a key lands: any script, segwit v0 with compressed keys only, or Taproot. */
export type KeyContext = "legacy" | "segwit" | "taproot";

/** Where a key lands and the network a WIF or extended key must be for. */
export interface KeyScope {
  readonly context: KeyContext;
  readonly network: Network;
}

/** A part of a descriptor that turns an index into bytes. */
export interface Part {
  /** Whether a key in it ends in a `/*` step, so the index matters. */
  readonly ranged: boolean;
  readonly at: (index: number) => Uint8Array;
}

/** Version bytes of the extended keys Core reads on each network. */
const EXTENDED_VERSIONS = {
  mainnet: { public: 0x0488b21e, private: 0x0488ade4 },
  testnet: { public: 0x043587cf, private: 0x04358394 },
} as const;

const ORIGIN = /^\[[0-9A-Fa-f]{8}(?:\/[0-9]+['h]?)*\]/u;
const STEP = /^([0-9]+)(['h]?)$/u;
const HEX = /^[0-9A-Fa-f]+$/u;

/**
 * Reads a `NUM` or `NUMh` step, refusing a number of 2^31 or more.
 * @param text - The step
 * @returns {number} Its BIP32 index, 2^31 up when hardened
 */
function readStep(text: string): number {
  if (text.startsWith("<")) throw new TypeError("Multipath <a;b> steps are not supported");
  const match = STEP.exec(text);
  const index = Number(match?.[1] ?? Number.NaN);
  if (match === null || !(index < HARDENED_OFFSET)) {
    throw new RangeError(
      "Key has a derivation step that is not a number below 2^31, with an optional h",
    );
  }
  return match[2] === "" ? index : index + HARDENED_OFFSET;
}

/**
 * Checks the key origin, whose steps must read like any other but change nothing.
 * @param text - Key expression
 * @returns {string} The expression without its origin
 */
function withoutOrigin(text: string): string {
  if (!text.startsWith("[")) return text;
  const origin = ORIGIN.exec(text)?.[0];
  if (origin === undefined) {
    throw new TypeError(
      "Key origin must be [ and 8 hex characters, then /NUM or /NUMh steps, then ]",
    );
  }
  for (const step of origin.slice(9, -1).split("/").slice(1)) readStep(step);
  const rest = text.slice(origin.length);
  if (rest === "") throw new TypeError("Key origin has no key after it");
  if (rest.startsWith("[")) throw new TypeError("Key has more than one origin");
  return rest;
}

/**
 * Narrows a full key to what the context takes.
 * @param key - Compressed or uncompressed SEC1 key
 * @param context - Where the key lands
 * @returns {Uint8Array} The key as the script holds it
 */
function fitKey(key: Uint8Array, context: KeyContext): Uint8Array {
  if (key.length === 65 && context !== "legacy") {
    throw new RangeError("Uncompressed keys are not allowed in segwit or Taproot");
  }
  return context === "taproot" ? key.subarray(1) : key;
}

/**
 * Reads a hex public key: compressed, uncompressed, or x-only in Taproot.
 * @param text - The key hex
 * @param context - Where the key lands
 * @returns {Uint8Array} The key as the script holds it
 */
function hexKey(text: string, context: KeyContext): Uint8Array {
  if (text.length === 64 && context !== "taproot") {
    throw new RangeError("x-only keys belong in tr() only");
  }
  if (text.length !== 64 && text.length !== 66 && text.length !== 130) {
    throw new RangeError("Hex key must be 66 characters, 130 uncompressed, or 64 x-only in tr()");
  }
  const key = text.length === 64 ? `02${text}` : text;
  convertPoint(key);
  return fitKey(Uint8Array.fromHex(key), context);
}

/**
 * Reads a WIF private key into its public key.
 * @param text - The WIF
 * @param scope - Where the key lands and the network the WIF must be for
 * @returns {Uint8Array} The key as the script holds it
 */
function wifKey(text: string, scope: KeyScope): Uint8Array {
  const { context, network } = scope;
  let decoded: DecodedWIF;
  try {
    decoded = decodeWIF(text, { chain: "bitcoin", network });
  } catch {
    throw new TypeError(
      `Key is not hex, a ${network} WIF or an extended key${text.includes("<") ? "; multipath <a;b> steps are not supported" : ""}`,
    );
  }
  const { privateKey, compressed } = decoded;
  return fitKey(Uint8Array.fromHex(multiplyGenerator(privateKey, { compressed })), context);
}

/**
 * Reads an extended key, without echoing it when it breaks.
 * @param encoded - Extended key that starts with xpub, xprv, tpub or tprv
 * @param network - Network it must be for
 * @returns {HDKey} The key
 */
function readExtendedKey(encoded: string, network: Network): HDKey {
  if (encoded.startsWith("x") !== (network === "mainnet")) {
    const accepted = network === "mainnet" ? "an xpub or xprv" : "a tpub or tprv";
    throw new RangeError(`Extended key on ${network} must be ${accepted}`);
  }
  try {
    return HDKey.fromExtendedKey(encoded, EXTENDED_VERSIONS[network]);
  } catch {
    throw new TypeError("Invalid extended key encoding or checksum");
  }
}

/**
 * Reads the steps after an extended key.
 * @param texts - The steps, the last one possibly `*`, `*'` or `*h`
 * @returns {{ steps: number[]; wildcard?: number }} Their indices and the first one `*` stands for
 */
function readSteps(texts: readonly string[]): { steps: number[]; wildcard?: number } {
  const wildcard = /^\*(['h]?)$/u.exec(texts.at(-1) ?? "");
  if (wildcard === null) return { steps: texts.map((step) => readStep(step)) };
  return {
    steps: texts.slice(0, -1).map((step) => readStep(step)),
    wildcard: wildcard[1] === "" ? 0 : HARDENED_OFFSET,
  };
}

/**
 * Reads an extended key and its steps, deriving the fixed part once.
 * @param text - The key and its steps
 * @param scope - Where the key lands and the network the extended key must be for
 * @returns {Part} The key, ranged when the last step is `*`
 */
function extendedKey(text: string, scope: KeyScope): Part {
  const { context, network } = scope;
  const [encoded = "", ...rest] = text.split("/");
  const root = readExtendedKey(encoded, network);
  const { steps, wildcard } = readSteps(rest);
  if (
    root.privateKey === null &&
    [...steps, wildcard ?? 0].some((step) => step >= HARDENED_OFFSET)
  ) {
    throw new RangeError("Hardened steps need the extended private key");
  }
  const parent = steps.reduce((node, step) => node.deriveChild(step), root);
  const landed = (publicKey: Uint8Array | null): Uint8Array => {
    if (publicKey === null) throw new Error("Extended key has no public key");
    return fitKey(publicKey, context);
  };
  if (wildcard === undefined) {
    const fixed = landed(parent.publicKey);
    return { ranged: false, at: () => fixed };
  }
  return { ranged: true, at: (index) => landed(parent.deriveChild(wildcard + index).publicKey) };
}

/**
 * Reads a BIP380 key expression: an origin, then hex, a WIF, or an extended key with steps.
 * @param expression - Key expression
 * @param scope - Where the key lands and the network a WIF or extended key must be for
 * @returns {Part} The SEC1 key at each index, x-only in Taproot
 */
export function parseKey(expression: string, scope: KeyScope): Part {
  const text = withoutOrigin(expression);
  if (/^[xt](?:pub|prv)/u.test(text)) return extendedKey(text, scope);
  if (text.includes("/")) throw new TypeError("Only extended keys take derivation steps");
  const key = HEX.test(text) ? hexKey(text, scope.context) : wifKey(text, scope);
  return { ranged: false, at: () => key };
}
