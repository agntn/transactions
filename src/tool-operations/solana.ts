import type { ToolResult } from "@agntn/tools";
import { decode, type Instruction, type Transaction, type Transfer } from "../solana/index.ts";

function transferText(transfer: Transfer): string {
  if ("lamports" in transfer) return `${transfer.name}: ${transfer.lamports} lamports`;
  const decimals = "decimals" in transfer ? `, decimals ${transfer.decimals}` : "";
  const fee = "fee" in transfer ? `, fee ${transfer.fee}` : "";
  return `${transfer.name}: ${transfer.amount} base units${decimals}${fee}`;
}

function instructionText(instruction: Instruction, index: number): string {
  const { programId, accountIndexes, transfer, dataHex } = instruction;
  const data = transfer ? transferText(transfer) : `data: ${dataHex || "empty"}`;
  return `Instruction ${index}: ${programId} [${accountIndexes.join(", ")}] ${data}`;
}

/**
 * Keeps account numbers stable even without the lookup tables.
 * @param transaction - Base64 or hex from a file or RPC
 * @returns {ToolResult<Transaction>} The signed message fields and signature checks
 */
export function decodeSolana(transaction: string): ToolResult<Transaction> {
  const details = decode(transaction);
  const { version, recentBlockhash, accounts, signers, instructions } = details;
  const lines = [
    `Solana ${version === 0 ? "v0" : version}`,
    `Recent blockhash: ${recentBlockhash}`,
  ];
  for (const [index, account] of accounts.entries()) {
    const key =
      "lookupTable" in account
        ? `unresolved: ${account.lookupTable}[${account.lookupIndex}]`
        : account.publicKey;
    lines.push(`Account ${index} (${account.writable ? "writable" : "readonly"}): ${key}`);
    const signer = signers[index];
    if (signer)
      lines.push(`  Signature (${signer.valid ? "valid" : "invalid"}): ${signer.signature}`);
  }
  for (const [index, instruction] of instructions.entries()) {
    lines.push(instructionText(instruction, index));
  }
  return { content: [{ type: "text", text: lines.join("\n") }], details };
}
