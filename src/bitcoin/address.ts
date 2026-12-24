import { encodeAddress } from "@agntn/chains";
import { base58 } from "@agntn/encodings/base58";
import { segwit } from "@agntn/encodings/bech32";
import { concatBytes } from "../core/bytes.ts";
import { encodeTestnetCashAddr } from "./cashaddr.ts";
import type { OutputTemplate } from "./templates.ts";

/** Network an address is written for. */
export type Network = "mainnet" | "testnet";

/** Bitcoin's testnet3 prefixes, which testnet4 and signet share. `@agntn/chains` has mainnets only. */
const TESTNET = {
  p2pkh: { version: 0x6f },
  p2sh: { version: 0xc4 },
  p2wpkh: { witness: 0 },
  p2wsh: { witness: 0 },
  p2tr: { witness: 1 },
} as const;

/**
 * Reads the network option, mainnet unless testnet is named.
 * @param network - Option value
 * @returns {Network} The network
 * @throws {RangeError} For any other name
 */
export function readNetwork(network: unknown): Network {
  if (network === undefined) return "mainnet";
  if (network === "mainnet" || network === "testnet") return network;
  throw new RangeError("Network must be mainnet or testnet");
}

/**
 * Writes the Bitcoin address of an output.
 * @param template - What the output pays to
 * @param network - Network of the address
 * @returns {string} Base58Check, Bech32 or Bech32m
 */
export function bitcoinAddress(template: OutputTemplate, network: Network): string {
  const { kind, payload } = template;
  if (network === "mainnet") return encodeAddress("bitcoin", { kind, payload: payload.toHex() });
  const rule = TESTNET[kind];
  return "witness" in rule
    ? segwit.encode("tb", rule.witness, payload)
    : base58.encode(concatBytes([Uint8Array.of(rule.version), payload]), { check: true });
}

/**
 * Writes the Bitcoin Cash address of a script hash.
 * @param hash - HASH160 for P2SH, double SHA-256 for P2SH32
 * @param network - Network of the address
 * @returns {string} CashAddr with its prefix
 */
export function cashScriptAddress(hash: Uint8Array, network: Network): string {
  return network === "mainnet"
    ? encodeAddress("bitcoincash", { kind: "p2sh", payload: hash.toHex() })
    : encodeTestnetCashAddr(hash);
}
