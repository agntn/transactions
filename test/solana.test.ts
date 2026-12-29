import { describe, expect, it } from "vite-plus/test";
import { decode } from "../src/solana/index.ts";
import { solana } from "./fixtures/solana.ts";

const legacy = Uint8Array.fromBase64(solana.legacy);
const v0 = Uint8Array.fromBase64(solana.v0);
const unsigned = Uint8Array.fromBase64(solana.unsigned);
const token = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const system = "11111111111111111111111111111111";

describe("Solana signatures and instructions", () => {
  it("checks a legacy transfer against its payer in base64 and hex", () => {
    const tx = decode(solana.legacy);
    expect(tx).toEqual({
      version: "legacy",
      header: {
        numRequiredSignatures: 1,
        numReadonlySignedAccounts: 0,
        numReadonlyUnsignedAccounts: 1,
      },
      signers: [
        {
          publicKey: solana.payer,
          signature:
            "WiMbqubaoLfcRdKp94KbxqouYM1HsFqbicpTWptexmUfHYqiTevAA9576XgMsX2zW8fBYWTcR9jqq153v4vVLoX",
          valid: true,
        },
      ],
      accounts: [
        { publicKey: solana.payer, writable: true },
        { publicKey: "G1aV1mGXdVS7ykc7pkjBPeb7EGZM4Azdtw2VZeD9DAjU", writable: true },
        { publicKey: system, writable: false },
      ],
      recentBlockhash: "ENRvNDRoD4XLKcn546SoahueAXdYj8YUmuzCQkQsNymQ",
      instructions: [
        {
          programIdIndex: 2,
          programId: system,
          accountIndexes: [0, 1],
          dataHex: "020000007038390000000000",
          transfer: { name: "System.Transfer", lamports: "3750000" },
        },
      ],
    });
    expect(decode(legacy.toHex())).toEqual(tx);
    expect(decode(` 0X${legacy.toHex().toUpperCase()}\n`)).toEqual(tx);
  });

  it("checks both signatures over the whole v0 message, lookups included", () => {
    const { signers, version } = decode(solana.v0);
    expect(version).toBe(0);
    expect(signers).toMatchObject([
      { publicKey: solana.payer, valid: true },
      { publicKey: "BbSiNYEWzGWpqZQEjpo5GjDFkG1E3QQYG2DWm2iUhcmN", valid: true },
    ]);
    const verdicts = (bytes: Uint8Array) => decode(bytes.toBase64()).signers.map((s) => s.valid);
    expect(verdicts(v0.with(1, 0))).toEqual([false, true]);
    expect(verdicts(v0.with(65, 0))).toEqual([true, false]);
    expect(verdicts(v0.with(-2, 1))).toEqual([false, false]);
  });

  it("puts writable slots from both tables ahead of any readonly slot", () => {
    const { instructions, accounts } = decode(solana.v0);
    expect(accounts[1]).toMatchObject({ writable: false });
    expect(accounts.slice(5)).toEqual([
      { publicKey: null, lookupTable: solana.table, lookupIndex: 2, writable: true },
      { publicKey: null, lookupTable: solana.table, lookupIndex: 1, writable: true },
      {
        publicKey: null,
        lookupTable: "6z6PS5zxwEfQr6ddYAdjSso4e65SkuMyxxE1ZcUuQU72",
        lookupIndex: 0,
        writable: true,
      },
      { publicKey: null, lookupTable: solana.table, lookupIndex: 3, writable: false },
      { publicKey: null, lookupTable: solana.table, lookupIndex: 0, writable: false },
    ]);
    expect(instructions).toMatchObject([
      {
        programId: token,
        accountIndexes: [5, 8, 6, 1],
        transfer: { name: "SPL Token.TransferChecked", amount: "9007199254740993", decimals: 6 },
      },
      {
        programId: system,
        accountIndexes: [0, 7],
        transfer: { name: "System.Transfer", lamports: "3750000" },
      },
      { programId: solana.program, accountIndexes: [9], dataHex: "" },
    ]);
  });

  it("keeps index 2 unresolved and refuses an all-zero signature", () => {
    const tx = decode(solana.unsigned);
    expect(tx.signers).toMatchObject([{ valid: false }]);
    expect(tx.instructions[0]?.accountIndexes).toEqual([2]);
    expect(tx.accounts[2]).toEqual({
      publicKey: null,
      lookupTable: solana.table,
      lookupIndex: 0,
      writable: false,
    });
  });
});

/* Replace the last static key and the sole instruction in the legacy packet. */
function instruction(program: string, accounts: readonly number[], data: readonly number[]) {
  const packet = Uint8Array.of(
    ...legacy.subarray(0, 198),
    2,
    accounts.length,
    ...accounts,
    data.length,
    ...data,
  );
  packet.set(Uint8Array.fromHex(program), 133);
  return decode(packet.toHex()).instructions[0];
}

const spl = "06ddf6e1d765a193d9cbe146ceeb79ac1cb485ed5f5b37913a8cf5857eff00a9";
const spl2022 = "06ddf6e1ee758fde18425dbce46ccddab61afc4d83b90d27febdf928d8a18bfc";
const max = [...new Uint8Array(8).fill(255)];

describe("transfer layouts", () => {
  it("reads a full u64 and permits extra multisig signers", () => {
    expect(instruction(spl, [0, 1, 0, 1], [3, ...max])?.transfer).toEqual({
      name: "SPL Token.Transfer",
      amount: "18446744073709551615",
    });
  });

  it("recognizes the fee extension only on Token-2022", () => {
    const data = [26, 1, ...max, 9, 2, 0, 0, 0, 0, 0, 0, 0];
    expect(instruction(spl2022, [0, 1, 1, 0], data)?.transfer).toEqual({
      name: "SPL Token.TransferCheckedWithFee",
      amount: "18446744073709551615",
      decimals: 9,
      fee: "2",
    });
    expect(instruction(spl, [0, 1, 1, 0], data)?.transfer).toBeUndefined();
  });

  it("checks the seed length before naming a System transfer with seed", () => {
    const data = [11, 0, 0, 0, ...max, 1, ...new Uint8Array(7), 97, ...new Uint8Array(32)];
    expect(instruction("00".repeat(32), [0, 1, 0], data)?.transfer).toEqual({
      name: "System.TransferWithSeed",
      lamports: "18446744073709551615",
    });
    expect(instruction("00".repeat(32), [0, 1, 0], data.with(12, 2))?.transfer).toBeUndefined();
  });

  it("keeps unknown programs and incomplete transfers as raw data", () => {
    const data = [3, ...max];
    const unknown = instruction("12".repeat(32), [0, 1, 0], data);
    expect(unknown?.dataHex).toBe("03ffffffffffffffff");
    expect(unknown?.transfer).toBeUndefined();
    expect(instruction(spl, [0, 1], data)?.transfer).toBeUndefined();
    expect(instruction(spl, [0, 1, 0], data.slice(1))?.transfer).toBeUndefined();
    expect(instruction(spl, [0, 1, 0], [...data, 0])?.transfer).toBeUndefined();
  });
});

describe("Solana wire bounds", () => {
  it.each([legacy, v0])("refuses every proper prefix and trailing bytes", (packet) => {
    for (let i = 0; i < packet.length; i++) {
      expect(() => decode(packet.subarray(0, i).toBase64())).toThrow();
    }
    expect(() => decode(`${packet.toHex()}00`)).toThrow("Trailing bytes");
  });

  it.each([
    [unsigned.with(65, 0x81), "version 1"],
    [legacy.with(65, 2), "Signature count"],
    [legacy.with(66, 1), "fee payer"],
    [legacy.with(67, 3), "more accounts"],
    [legacy.with(198, 0), "Program index 0"],
    [unsigned.with(167, 2), "Program index 2"],
    [unsigned.with(169, 3), "account at index 3"],
    [unsigned.subarray(0, 206).with(205, 0), "Empty Solana address lookup"],
  ] as const)("rejects bad message structure (case %#)", (packet, reason) => {
    expect(() => decode(packet.toBase64())).toThrow(reason);
  });

  it("keeps index 255 but refuses a 257th account", () => {
    const lookups = (count: number) =>
      Uint8Array.of(
        ...unsigned.subarray(0, 205).with(169, 255),
        count,
        1,
        ...new Uint8Array(count),
      );
    expect(decode(lookups(254).toHex()).accounts[255]).toMatchObject({ lookupTable: solana.table });
    expect(() => decode(lookups(255).toHex())).toThrow("256 accounts");
  });

  it("allows a full packet with a two-byte data length", () => {
    const raw = Uint8Array.of(...legacy.subarray(0, 202), 0x84, 8, ...new Uint8Array(1028));
    expect(decode(`0x${raw.toHex()}\r\n`).instructions[0]?.dataHex).toBe("00".repeat(1028));
    expect(() => decode(`${raw.toHex()}00`)).toThrow("1232 bytes");
    expect(() => decode("0".repeat(2469))).toThrow("too long");
  });

  it.each([
    [0x81, 0],
    [0x81, 0x80, 0],
    [0x80, 0x80, 4],
    [0x80, 0x80, 0x80],
  ])("refuses alias or overflowing compact lengths", (...prefix) => {
    const raw = Uint8Array.of(...prefix, ...legacy.subarray(1));
    expect(() => decode(raw.toBase64())).toThrow("compact-u16");
  });

  it.each(["0xabz0", "0xabc", "not base64!", `${solana.legacy.slice(0, -2)}B=`])(
    "refuses malformed text",
    (text) => {
      expect(() => decode(text)).toThrow();
    },
  );
});
