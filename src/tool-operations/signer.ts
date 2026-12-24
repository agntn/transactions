import type { ToolResult } from "@agntn/tools";
import { recoverSigner, type TransactionJson, type TransactionSigner } from "../evm/signer.ts";
import { MAX_TRANSACTION_HEX_LENGTH } from "../tool-contract.ts";

/** The signer of a transaction and the signature it left. */
export interface SignerDetails extends Omit<TransactionSigner, "chainId"> {
  /** Decimal, since a chain id may outgrow a JSON number. Absent without EIP-155. */
  readonly chainId?: string;
}

/**
 * Reads the transaction argument: JSON when it opens with a brace, raw hex otherwise. A whole
 * JSON-RPC response gives its `result`, either form.
 * @param value - Raw hex or a node's JSON as text
 * @returns {string | TransactionJson} What `recoverSigner` takes
 * @throws {RangeError} When raw hex is too long
 * @throws {TypeError} When the JSON does not parse
 */
function signedTransaction(value: string): string | TransactionJson {
  const text = value.trim();
  if (!text.startsWith("{")) {
    if (text.length - (text.startsWith("0x") ? 2 : 0) > MAX_TRANSACTION_HEX_LENGTH) {
      throw new RangeError(`Transaction must not exceed ${MAX_TRANSACTION_HEX_LENGTH} hex digits`);
    }
    return text;
  }
  let json: object;
  try {
    json = JSON.parse(text) as object;
  } catch {
    throw new TypeError("Transaction JSON does not parse");
  }
  return ("result" in json ? json.result : json) as string | TransactionJson;
}

/**
 * Names the signing rule a transaction follows.
 * @param signer - The recovered signer
 * @returns {string} Its type line
 */
function typeLine(signer: TransactionSigner): string {
  const { transactionType, chainId } = signer;
  if (chainId === undefined) return "Type: legacy without EIP-155, so no chain id";
  if (transactionType === 0) return `Type: legacy with EIP-155, chain ${chainId}`;
  return `Type: ${transactionType === 1 ? "1 (EIP-2930)" : "2 (EIP-1559)"}, chain ${chainId}`;
}

/**
 * Recovers the signer of a signed EVM transaction, with r, s and the digest z it signed.
 * @param transaction - Raw hex, 0x optional, or the `eth_getTransactionByHash` object as JSON
 * @returns {ToolResult<SignerDetails>} Public key, address, hash, r, s and z
 */
export function recoverTransactionSigner(transaction: string): ToolResult<SignerDetails> {
  const signer = recoverSigner(signedTransaction(transaction));
  const { chainId, ...rest } = signer;
  const text = [
    typeLine(signer),
    `Hash: ${signer.hash}`,
    `Public key: ${signer.publicKey}`,
    `Address: ${signer.address}`,
    `r: ${signer.r}`,
    `s: ${signer.s}`,
    `z: ${signer.z}`,
  ].join("\n");
  return {
    content: [{ type: "text", text }],
    details: chainId === undefined ? rest : { ...rest, chainId: chainId.toString() },
  };
}
