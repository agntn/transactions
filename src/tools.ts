/** The transaction tools, declared once for MCP, Pi, OMP, the AI SDK and the CLI. */

import { defineTool, lazy, Type, type ToolDefinition } from "@agntn/tools";
import { MAX_MULTISIG_KEYS } from "./bitcoin/script/limits.ts";
import { isHex, MAX_PACKET_TEXT } from "./solana/packet.ts";
import {
  HEX_PATTERN,
  MAX_CHILD_INDEX,
  MAX_DESCRIPTOR_ADDRESSES,
  MAX_DESCRIPTOR_LENGTH,
  MAX_SCRIPT_HEX_LENGTH,
  MAX_SPENT_OUTPUTS,
  MAX_SPENT_SCRIPTS_HEX_LENGTH,
  MAX_TRANSACTION_HEX_LENGTH,
  MAX_TRANSACTION_JSON_LENGTH,
  NETWORKS,
  PUBLIC_KEY_PATTERN,
  SCRIPT_CHAINS,
} from "./tool-contract.ts";

/** One executor per tool, loaded on its first call, so a signature waits for no wallet code. */
const loadSignatures = /* @__PURE__ */ lazy(() => import("./tool-operations/signatures.ts"));
const loadSigner = /* @__PURE__ */ lazy(() => import("./tool-operations/signer.ts"));
const loadSolana = /* @__PURE__ */ lazy(() => import("./tool-operations/solana.ts"));
const loadScript = /* @__PURE__ */ lazy(() => import("./tool-operations/script.ts"));
const loadDescriptor = /* @__PURE__ */ lazy(() => import("./tool-operations/descriptor.ts"));

const network = Type.Optional(
  Type.Enum(NETWORKS, {
    description: "testnet covers testnet3, testnet4 and signet. Default: mainnet",
  }),
);

export const signaturesExtractTool = defineTool({
  name: "transactions_signatures_extract",
  title: "Extract Signatures",
  description:
    "Read the signatures of one Bitcoin transaction input with the sighash z each one signs, the r, s and z that nonce reuse analysis starts from. The spent script picks the rules: legacy for P2PKH, P2PK, bare multisig and P2SH, BIP143 for P2WPKH and P2WSH, native or nested, and BIP341 for a Taproot key path. Every hash type is read, ANYONECANPAY included, and each signature names the key it verifies under. Taproot script paths, scripts with OP_CODESEPARATOR and a scriptSig that checks signatures itself are refused.",
  snippet:
    "Use to get r, s and z of a Bitcoin input, for example to check two inputs for a reused r.",
  guidelines: [
    "Pass the raw signed transaction hex, the input index and the output it spends; an explorer gives the scriptPubKey and value",
    "Signatures from before BIP66 with loose DER are read too",
    "Two signatures by one key with the same r and a different z give that private key away",
  ],
  effect: "read",
  cli: {
    description: "r, s, z and key of each signature on a Bitcoin input",
    positional: ["transaction"],
    plain: ["transaction"],
    stdin: ["transaction"],
  },
  input: Type.Object(
    {
      transaction: Type.String({
        minLength: 2,
        maxLength: MAX_TRANSACTION_HEX_LENGTH,
        pattern: HEX_PATTERN,
        description: "Raw signed transaction as hex without 0x, with its witnesses",
      }),
      index: Type.Integer({
        minimum: 0,
        maximum: MAX_SPENT_OUTPUTS - 1,
        description: "Input to read, from 0",
      }),
      spent: Type.Array(
        Type.Object(
          {
            script: Type.String({
              maxLength: MAX_SCRIPT_HEX_LENGTH,
              pattern: HEX_PATTERN,
              description: "scriptPubKey of the spent output as hex without 0x",
            }),
            value: Type.Integer({
              minimum: 0,
              maximum: Number.MAX_SAFE_INTEGER,
              description: "Value of the spent output in satoshis",
            }),
          },
          { additionalProperties: false },
        ),
        {
          minItems: 1,
          maxItems: MAX_SPENT_OUTPUTS,
          description: `The output this input spends, or one per input in order. A Taproot input needs every one unless it signs with ANYONECANPAY; SegWit inputs need the value. All scripts together take at most ${MAX_SPENT_SCRIPTS_HEX_LENGTH} hex digits`,
        },
      ),
    },
    { additionalProperties: false },
  ),
  execute: async (input, { signal }) =>
    (await loadSignatures(signal)).extractInputSignatures(input),
});

export const signerRecoverTool = defineTool({
  name: "transactions_signer_recover",
  title: "Recover Signer",
  description:
    "Recover who signed an EVM transaction: the public key and address, the hash, and r, s and the digest z the signature signs. Takes the raw hex eth_getRawTransactionByHash gives or the JSON eth_getTransactionByHash gives, alone or as the whole JSON-RPC response. Reads legacy with and without EIP-155, type 1 (EIP-2930) and type 2 (EIP-1559). Type 3 blob and type 4 set code transactions are refused. A JSON transaction is rebuilt, and a hash or from that disagrees with the rebuild is an error, not a quiet wrong key.",
  snippet:
    "Use to get the public key of an EVM address that has sent a transaction, or r, s and z of its signature.",
  guidelines: [
    "Pass the hex or the JSON as it comes from the node. Extra fields such as blockHash are ignored",
    "Any EVM chain works: the chain id, when there is one, comes from the transaction itself",
    "Two transactions by one address with the same r and a different z give its private key away",
  ],
  effect: "read",
  cli: {
    description: "Public key, address, r, s and z behind an EVM transaction",
    positional: ["transaction"],
    plain: ["transaction"],
    stdin: ["transaction"],
  },
  input: Type.Object(
    {
      transaction: Type.String({
        minLength: 2,
        maxLength: MAX_TRANSACTION_JSON_LENGTH,
        description:
          "The signed transaction: raw hex, 0x optional, or the JSON of eth_getTransactionByHash, with or without the JSON-RPC response around it",
      }),
    },
    { additionalProperties: false },
  ),
  execute: async ({ transaction }, { signal }) =>
    (await loadSigner(signal)).recoverTransactionSigner(transaction),
});

export const solanaDecodeTool = defineTool({
  name: "transactions_solana_decode",
  title: "Decode Solana Transaction",
  description:
    "Check each signature on a legacy or v0 Solana transaction and list the programs it calls. System and SPL Token transfers show the amount. An account from a lookup table keeps its index, table address and slot. The key itself needs chain data.",
  snippet: "Use to check who signed a Solana transaction and what it asks each program to do.",
  guidelines: [
    "Pass the transaction bytes, not the transaction ID. For getTransaction with base64 encoding, take the first item of the transaction pair",
    "A valid signature says nothing about whether a transfer went through",
  ],
  effect: "read",
  cli: {
    description: "Check Solana signatures and read instructions without a node",
    positional: ["transaction"],
    plain: ["transaction"],
    stdin: ["transaction"],
  },
  input: Type.Object(
    {
      transaction: Type.String({
        minLength: 2,
        maxLength: MAX_PACKET_TEXT,
        description: "Serialized legacy or v0 transaction in base64 or hex, 0x optional for hex",
      }),
    },
    { additionalProperties: false },
  ),
  execute: async ({ transaction }, { signal }) =>
    (await loadSolana(signal)).decodeSolana(transaction),
});

export const scriptAddressGetTool = defineTool({
  name: "transactions_script_address_get",
  title: "Get Script Address",
  description:
    "Get the addresses that pay to a script, all at once: P2SH, P2WSH and P2SH-P2WSH on Bitcoin, P2SH and P2SH32 on Bitcoin Cash. Pass a redeem or witness script as hex, or build an m-of-n OP_CHECKMULTISIG from public keys, in the given order or sorted as BIP67 does. A script too large for a wrapper gets the reason in place of that address.",
  snippet: "Use to check a multisig or a known redeemScript against a target address.",
  guidelines: [
    "Pass script, or publicKeys with threshold; sorted: true for BIP67 and sortedmulti",
    "Every wrapper comes back in one call, so compare the target against each",
    "transactions_descriptor_derive takes the same Bitcoin scripts written as sh(), wsh() or sh(wsh())",
  ],
  effect: "read",
  cli: {
    description: "Addresses of a script or an m-of-n multisig",
    positional: ["script"],
    plain: ["script"],
    stdin: ["script"],
  },
  input: Type.Object(
    {
      script: Type.Optional(
        Type.String({
          maxLength: MAX_SCRIPT_HEX_LENGTH,
          pattern: HEX_PATTERN,
          description:
            "Redeem or witness script as hex without 0x, such as a known redeemScript. Leave out to build a multisig from publicKeys",
        }),
      ),
      threshold: Type.Optional(
        Type.Integer({
          minimum: 1,
          maximum: MAX_MULTISIG_KEYS,
          description: "Signatures the multisig needs, m of m-of-n; goes with publicKeys",
        }),
      ),
      publicKeys: Type.Optional(
        Type.Array(Type.String({ pattern: PUBLIC_KEY_PATTERN }), {
          maxItems: MAX_MULTISIG_KEYS,
          description: `Multisig keys as compressed or uncompressed SEC1 hex, 1 to ${MAX_MULTISIG_KEYS}, in script order unless sorted`,
        }),
      ),
      sorted: Type.Optional(
        Type.Boolean({
          description:
            "Sort publicKeys by their bytes, as BIP67 and sortedmulti do. Default: false",
        }),
      ),
      chain: Type.Optional(
        Type.Enum(SCRIPT_CHAINS, {
          description: "bitcoincash writes CashAddr. Default: bitcoin",
        }),
      ),
      network,
    },
    { additionalProperties: false },
  ),
  execute: async (input, { signal }) => (await loadScript(signal)).getScriptAddress(input),
});

export const descriptorDeriveTool = defineTool({
  name: "transactions_descriptor_derive",
  title: "Derive Descriptor Addresses",
  description:
    "Derive Bitcoin addresses from an output descriptor as Core writes it: pkh, wpkh, sh(wpkh), sh, wsh and sh(wsh) over pk, pkh, multi and sortedmulti, and tr with a script tree of pk, pkh, multi_a and sortedmulti_a leaves. Checks the #checksum when the descriptor carries one and gives it either way. Keys are hex, WIF, xpub or xprv with key origins, derivation steps and a final /* for a range; hardened steps after an xpub need the xprv. Bare pk(), multi(), raw(), addr() and multipath <0;1> steps are refused. A WIF or xprv enters the transcript, so use only public or disposable keys.",
  snippet: "Use to turn a wallet's descriptor into its addresses or to get its checksum.",
  guidelines: [
    `A descriptor ending in /* is ranged: index picks the first child and count how many, ${MAX_DESCRIPTOR_ADDRESSES} at most`,
    "Write a multipath <0;1> descriptor as one descriptor per branch",
  ],
  effect: "read",
  cli: {
    description: "Addresses and checksum of a Bitcoin output descriptor",
    positional: ["descriptor"],
    plain: ["descriptor"],
    stdin: ["descriptor"],
  },
  input: Type.Object(
    {
      descriptor: Type.String({
        minLength: 1,
        maxLength: MAX_DESCRIPTOR_LENGTH,
        description:
          "Output descriptor, with or without #checksum: pkh, wpkh, sh, wsh or tr. Keys are hex, WIF, xpub or xprv with /NUM and /NUMh steps and an optional final /*",
      }),
      index: Type.Optional(
        Type.Integer({
          minimum: 0,
          maximum: MAX_CHILD_INDEX,
          description: "First index of a ranged descriptor, one with /*. Default: 0",
        }),
      ),
      count: Type.Optional(
        Type.Integer({
          minimum: 1,
          maximum: MAX_DESCRIPTOR_ADDRESSES,
          description: `Addresses of a ranged descriptor from index on, up to ${MAX_DESCRIPTOR_ADDRESSES}. Default: 1`,
        }),
      ),
      network,
    },
    { additionalProperties: false },
  ),
  execute: async (input, { signal }) => (await loadDescriptor(signal)).deriveDescriptor(input),
});

export const transactionsTools = [
  signaturesExtractTool,
  signerRecoverTool,
  solanaDecodeTool,
  scriptAddressGetTool,
  descriptorDeriveTool,
] as const satisfies readonly ToolDefinition[];

/**
 * What the Pi and OMP status lines show after a tool's title. Never the argument itself: a raw
 * transaction fills the screen, and a descriptor may hold a private key.
 */
export const callSummaries: Readonly<
  Record<
    (typeof transactionsTools)[number]["name"],
    (args: Readonly<Record<string, unknown>>) => string
  >
> = {
  transactions_signatures_extract: ({ index }) =>
    typeof index === "number" ? `input ${index}` : "",
  transactions_signer_recover: ({ transaction }) =>
    typeof transaction === "string" && transaction.trimStart().startsWith("{") ? "JSON" : "raw",
  transactions_solana_decode: ({ transaction }) =>
    typeof transaction === "string" ? (isHex(transaction.trimStart()) ? "hex" : "base64") : "",
  transactions_script_address_get: ({ threshold, publicKeys }) =>
    typeof threshold === "number" && Array.isArray(publicKeys)
      ? `${threshold}-of-${publicKeys.length}`
      : "script",
  transactions_descriptor_derive: ({ descriptor }) =>
    typeof descriptor === "string" ? (/^\s*([a-z]+)\(/u.exec(descriptor)?.[1] ?? "") : "",
};
