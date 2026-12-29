const SYSTEM = "11111111111111111111111111111111";
const TOKEN = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

/** Decimal strings keep all 64 bits, even through JSON. */
export type Transfer =
  | { readonly name: "System.Transfer" | "System.TransferWithSeed"; readonly lamports: string }
  | { readonly name: "SPL Token.Transfer"; readonly amount: string }
  | {
      readonly name: "SPL Token.TransferChecked";
      readonly amount: string;
      readonly decimals: number;
    }
  | {
      readonly name: "SPL Token.TransferCheckedWithFee";
      readonly amount: string;
      readonly decimals: number;
      readonly fee: string;
    };

function systemTransfer(data: DataView, accounts: number): Transfer | undefined {
  if (data.byteLength < 12 || accounts < 2) return undefined;
  const tag = data.getUint32(0, true);
  if (tag === 2 && data.byteLength === 12) {
    return { name: "System.Transfer", lamports: data.getBigUint64(4, true).toString() };
  }
  /* The seed sits between its u64 length and a 32-byte owner. */
  if (tag === 11 && accounts >= 3 && data.byteLength >= 52) {
    if (data.getBigUint64(12, true) === BigInt(data.byteLength - 52)) {
      return { name: "System.TransferWithSeed", lamports: data.getBigUint64(4, true).toString() };
    }
  }
  return undefined;
}

function tokenTransfer(data: DataView, accounts: number): Transfer | undefined {
  if (data.byteLength < 9 || accounts < 3) return undefined;
  const tag = data.getUint8(0);
  if (tag === 3 && data.byteLength === 9) {
    return { name: "SPL Token.Transfer", amount: data.getBigUint64(1, true).toString() };
  }
  if (tag === 12 && data.byteLength === 10 && accounts >= 4) {
    return {
      name: "SPL Token.TransferChecked",
      amount: data.getBigUint64(1, true).toString(),
      decimals: data.getUint8(9),
    };
  }
  return undefined;
}

function transferWithFee(data: DataView, accounts: number): Transfer | undefined {
  if (accounts < 4 || data.getUint8(0) !== 26 || data.getUint8(1) !== 1) return undefined;
  return {
    name: "SPL Token.TransferCheckedWithFee",
    amount: data.getBigUint64(2, true).toString(),
    decimals: data.getUint8(10),
    fee: data.getBigUint64(11, true).toString(),
  };
}

/**
 * Names only transfers with the right program and layout.
 * @param programId - Invoked program
 * @param instruction - Its bytes and account indexes
 * @returns {Transfer | undefined} The amount requested, not proof of payment
 */
export function transferOf(
  programId: string,
  instruction: { readonly data: Uint8Array; readonly accountIndexes: readonly number[] },
): Transfer | undefined {
  const { data, accountIndexes } = instruction;
  if (programId !== SYSTEM && programId !== TOKEN && programId !== TOKEN_2022) return undefined;
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  if (programId === SYSTEM) return systemTransfer(view, accountIndexes.length);
  if (programId === TOKEN_2022 && data.length === 19) {
    return transferWithFee(view, accountIndexes.length);
  }
  return tokenTransfer(view, accountIndexes.length);
}
