import { sha256 } from "@agntn/hashes/sha2";
import { describe, expect, it } from "vite-plus/test";
import {
  decode,
  decodeWitness,
  encode,
  encodeWitness,
  extractSignatures,
  legacySighash,
  segwitSighash,
  taprootSighash,
  txid,
  type Transaction,
} from "../src/bitcoin/index.ts";
import { mainnetTaproot, transactionVectors } from "./fixtures/vectors.ts";

const { legacy, p2wpkh, p2shP2wpkh, p2shP2wsh, taproot, reusedNonce2012 } = transactionVectors;

/* Spent outputs of the BIP341 vector with values as bigints, the shape the sighash takes. */
const taprootSpent = taproot.spent.map((output) => ({
  value: BigInt(output.value),
  script: Uint8Array.fromHex(output.script),
}));

/* A txid in the order an explorer prints it. */
const printed = (transaction: Transaction): string => txid(transaction).toReversed().toHex();

/* What a call throws, so a test can check the type and the whole message at once. */
const thrown = (call: () => unknown): unknown => {
  try {
    call();
  } catch (error) {
    return error;
  }
  return undefined;
};

describe("decode", () => {
  it("reads the one output of the 2012 transaction, the P2PKH both inputs spend", () => {
    const { outputs, inputs, lockTime } = decode(reusedNonce2012.transaction);
    expect(inputs).toHaveLength(2);
    expect(lockTime).toBe(0);
    expect(outputs.map(({ value, script }) => [value, script.toHex()])).toEqual([
      [100_000n, reusedNonce2012.spent[0].script],
    ]);
  });

  it("reads the outputs of the signed BIP143 P2WPKH example, witnesses and all", () => {
    const { outputs, inputs, lockTime } = decode(p2wpkh.transaction);
    expect(outputs.map(({ value, script }) => [value, script.toHex()])).toEqual([
      [112_340_000n, "76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac"],
      [223_450_000n, "76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac"],
    ]);
    expect(inputs[1]?.witness[1]?.toHex()).toBe(p2wpkh.publicKey);
    expect(lockTime).toBe(17);
  });

  /* An input with an empty scriptSig: outpoint, script length and sequence. */
  const blankInput = `${"00".repeat(36)}00ffffffff`;

  /* Callers tell a broken transaction from their own error by the first word. */
  it.each([
    ["0100", "Transaction ends early"],
    [`${reusedNonce2012.transaction}00`, "Transaction has bytes past its end"],
    ["01000000000200000000", "Transaction has an unknown witness flag"],
    ["010000000001000000000000", "Transaction has no inputs"],
    [
      `01000000000101${blankInput}000000000000`,
      "Transaction has a witness marker without witnesses",
    ],
    [`01000000fd0100${blankInput}0000000000`, "Transaction holds a non-canonical length"],
  ])("refuses %s", (raw, message) => {
    const error = thrown(() => decode(raw));
    expect(error).toBeInstanceOf(RangeError);
    expect(error).toMatchObject({ message });
  });

  it("refuses text that is no hex", () => {
    expect(thrown(() => decode("0x00"))).toEqual(
      new TypeError("Transaction must be hex without 0x"),
    );
  });
});

describe("encode and txid", () => {
  it.each([
    ["legacy", reusedNonce2012.transaction],
    ["P2WPKH", p2wpkh.transaction],
    ["P2SH-P2WPKH", p2shP2wpkh.transaction],
    ["P2SH-P2WSH", p2shP2wsh.transaction],
    ["unsigned Taproot", taproot.unsigned],
    ["signed Taproot", taproot.signed],
    ["mainnet Taproot", mainnetTaproot.transaction],
  ])("writes back every byte of the %s transaction", (_name, raw) => {
    expect(encode(decode(raw))).toBe(raw);
  });

  it("matches the txids of two mainnet transactions, one with a witness", () => {
    expect(printed(decode(reusedNonce2012.transaction))).toBe(reusedNonce2012.txid);
    expect(printed(decode(mainnetTaproot.transaction))).toBe(mainnetTaproot.txid);
  });

  it("leaves the witnesses out on request, which keeps the txid", () => {
    const signed = decode(p2wpkh.transaction);
    const stripped = decode(encode(signed, { witness: false }));
    expect(stripped.inputs.every((input) => input.witness.length === 0)).toBe(true);
    expect(stripped.outputs).toEqual(signed.outputs);
    expect(txid(stripped)).toEqual(txid(signed));
  });

  it("frames 300 outputs and a 70,000 byte script the way decode reads them", () => {
    const { version, inputs, lockTime } = decode(reusedNonce2012.transaction);
    const small = { value: 1n, script: Uint8Array.of(0x51) };
    const outputs = Array.from({ length: 300 }, () => small);
    const wide = {
      version,
      inputs,
      lockTime,
      outputs: [...outputs, { value: 2n ** 64n - 1n, script: new Uint8Array(70_000) }],
    };
    expect(decode(encode(wide))).toEqual(wide);
  });

  it("refuses a number or a txid its field cannot hold", () => {
    const transaction = decode(reusedNonce2012.transaction);
    const [input] = transaction.inputs;
    if (input === undefined) throw new Error("missing input");
    expect(() => encode({ ...transaction, version: -1 })).toThrow(RangeError);
    expect(() => encode({ ...transaction, lockTime: 2 ** 32 })).toThrow(RangeError);
    expect(() =>
      encode({ ...transaction, outputs: [{ value: 2n ** 64n, script: new Uint8Array() }] }),
    ).toThrow(RangeError);
    expect(() =>
      encode({ ...transaction, inputs: [{ ...input, txid: new Uint8Array(31) }] }),
    ).toThrow("Input txid must be 32 bytes");
  });
});

describe("witness stacks", () => {
  it("writes and reads a stack, the form a BIP322 simple signature takes", () => {
    const stack = decode(p2wpkh.transaction).inputs[1]?.witness ?? [];
    const bytes = encodeWitness(stack);
    expect(bytes.subarray(0, 2)).toEqual(Uint8Array.of(2, 0x47));
    expect(decodeWitness(bytes)).toEqual(stack);
    expect(decodeWitness(Uint8Array.of(0))).toEqual([]);
  });

  /* The caller names the witness, so the message is a bare fragment. */
  it("says what is wrong with a stack without naming it", () => {
    expect(thrown(() => decodeWitness(Uint8Array.of(1, 5, 0)))).toEqual(
      new RangeError("ends early"),
    );
    expect(thrown(() => decodeWitness(Uint8Array.of(0, 0)))).toEqual(
      new RangeError("has bytes past its end"),
    );
  });
});

describe("legacy sighash", () => {
  it.each(Object.entries(legacy))("matches Bitcoin Core's sighash.json: %s", (_name, row) => {
    const digest = legacySighash(decode(row.transaction), {
      index: row.index,
      scriptCode: Uint8Array.fromHex(row.script),
      hashType: row.hashType,
    });
    expect(digest.toReversed().toHex()).toBe(row.sighash);
  });

  it("signs one for SIGHASH_SINGLE past the last output, as Core does", () => {
    const transaction = decode(p2wpkh.transaction);
    const digest = legacySighash(
      { ...transaction, outputs: transaction.outputs.slice(0, 1) },
      { index: 1, scriptCode: new Uint8Array(), hashType: 3 },
    );
    expect(digest.toHex()).toBe(`01${"00".repeat(31)}`);
  });

  it("refuses an input the transaction doesn't have", () => {
    const transaction = decode(p2wpkh.transaction);
    expect(() => legacySighash(transaction, { index: 2, scriptCode: new Uint8Array() })).toThrow(
      "Transaction has no input 2",
    );
  });
});

describe("SegWit sighash", () => {
  const { preimage, sighash, spent } = p2wpkh;
  const keyHash = spent[1].script.slice(4);
  const options = {
    index: 1,
    scriptCode: Uint8Array.fromHex(`76a914${keyHash}88ac`),
    amount: BigInt(spent[1].value),
  };

  it("hashes the preimage BIP143 prints", () => {
    const digest = segwitSighash(decode(p2wpkh.transaction), options);
    expect(digest).toEqual(sha256(sha256(Uint8Array.fromHex(preimage))));
    expect(digest.toHex()).toBe(sighash);
  });

  /* 0x06 ends in the bits of SIGHASH_NONE, but all five low bits pick the rule. */
  it("signs everything under a hash type without a name", () => {
    const digest = segwitSighash(decode(p2wpkh.transaction), { ...options, hashType: 0x06 });
    const odd = Uint8Array.fromHex(`${preimage.slice(0, -8)}06000000`);
    expect(digest).toEqual(sha256(sha256(odd)));
  });
});

describe("Taproot sighash", () => {
  it.each(taproot.inputs)("matches BIP341 key path input $index", (input) => {
    const digest = taprootSighash(decode(taproot.unsigned), {
      index: input.index,
      spent: taprootSpent,
      hashType: input.hashType,
    });
    expect(digest.toHex()).toBe(input.sighash);
  });

  /* The message BIP341 prints, with the annex bit set and the hash of the framed annex behind it. */
  it("commits to an annex together with its length", () => {
    const { defaultMessage } = taproot;
    const annex = Uint8Array.of(0x50, 0x01, 0x02);
    const framed = sha256(Uint8Array.of(annex.length, ...annex)).toHex();
    const inputIndex = defaultMessage.slice(-8);
    const message = `${defaultMessage.slice(0, -10)}01${inputIndex}${framed}`;
    const tag = sha256(new TextEncoder().encode("TapSighash")).toHex();
    const digest = taprootSighash(decode(taproot.unsigned), {
      index: Number.parseInt(inputIndex.slice(0, 2), 16),
      spent: taprootSpent,
      hashType: 0x00,
      annex,
    });
    expect(digest).toEqual(sha256(Uint8Array.fromHex(`${tag}${tag}${message}`)));
  });

  it("refuses a hash type BIP341 does not define and SIGHASH_SINGLE without its output", () => {
    const transaction = decode(taproot.unsigned);
    for (const hashType of [0x04, 0x80, 0x84, -1]) {
      expect(() =>
        taprootSighash(transaction, { index: 0, spent: taprootSpent, hashType }),
      ).toThrow("Taproot takes no hash type");
    }
    expect(() =>
      taprootSighash(
        { ...transaction, outputs: [] },
        { index: 0, spent: taprootSpent, hashType: 0x03 },
      ),
    ).toThrow("needs an output 0");
  });

  it("refuses an input the transaction doesn't have, under every hash type", () => {
    const transaction = decode(taproot.unsigned);
    for (const hashType of [0x00, 0x81]) {
      expect(() =>
        taprootSighash(transaction, { index: 99, spent: taprootSpent, hashType }),
      ).toThrow("Transaction has no input 99");
    }
  });
});

describe("a signature read from mainnet", () => {
  it("verifies under the output key of a Taproot key path spend", () => {
    const { transaction, spent } = mainnetTaproot;
    expect(extractSignatures(transaction, { index: 0, spent })).toMatchObject([
      { type: "schnorr", publicKey: spent[0].script.slice(4) },
    ]);
  });
});
