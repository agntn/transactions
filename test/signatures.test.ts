import { multiplyGenerator, sign } from "@agntn/curves/secp256k1";
import { sha256 } from "@agntn/hashes/sha2";
import { recoverReusedNonce } from "@agntn/signatures/secp256k1";
import { describe, expect, it } from "vite-plus/test";
import { decode, encode, extractSignatures, legacySighash } from "../src/bitcoin/index.ts";
import { pushOf, scriptPushes } from "../src/bitcoin/opcodes.ts";
import { disposableKey, transactionVectors } from "./fixtures/vectors.ts";

const { p2wpkh, p2shP2wpkh, p2shP2wsh, taproot, reusedNonce2012 } = transactionVectors;

/* Two keys for scripts that hold a signature in their own script code, on input 0 of 2012. */
const secrets = [disposableKey.privateKey, `${"00".repeat(31)}02`] as const;
const [keyA, keyB] = [multiplyGenerator(secrets[0]), multiplyGenerator(secrets[1])];
const unsigned2012 = decode(reusedNonce2012.transaction);

/* r and s of a SIGHASH_ALL signature over input 0 and the given script code, as 128 hex digits. */
const signCode = (scriptCode: string, secret: string): string => {
  const code = Uint8Array.fromHex(scriptCode);
  const digest = legacySighash(unsigned2012, { index: 0, scriptCode: code }).toHex();
  return sign(secret, { digest }).signature;
};

/* The same as DER with its hash type, 71 bytes. */
const signInput = (scriptCode: string, secret: string): string => {
  const signature = signCode(scriptCode, secret);
  return `30440220${signature.slice(0, 64)}0220${signature.slice(64)}01`;
};

/* The 2012 transaction with input 0 spending through the given scriptSig. */
const withScriptSig = (scriptSig: string): string => {
  const inputs = unsigned2012.inputs.map((input, index) =>
    index === 0 ? { ...input, scriptSig: Uint8Array.fromHex(scriptSig) } : input,
  );
  return encode({ ...unsigned2012, inputs });
};

describe("pushOf", () => {
  it("pushes directly up to 75 bytes, then with the shortest OP_PUSHDATA", () => {
    const heads = [75, 76, 255, 256].map((length) =>
      pushOf(new Uint8Array(length)).subarray(0, 3).toHex(),
    );
    expect(heads).toEqual(["4b0000", "4c4c00", "4cff00", "4d0001"]);
  });
});

describe("extractSignatures", () => {
  it("reads a P2PK input by legacy rules and a P2WPKH input by BIP143", () => {
    const [p2pk] = extractSignatures(p2wpkh.transaction, { index: 0, spent: p2wpkh.spent });
    expect(p2pk).toMatchObject({ type: "ecdsa", hashType: 1, publicKey: p2wpkh.p2pkPublicKey });
    const [witness] = extractSignatures(p2wpkh.transaction, { index: 1, spent: p2wpkh.spent });
    expect(witness).toEqual({
      type: "ecdsa",
      r: "3609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a",
      s: "573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee",
      z: p2wpkh.sighash,
      hashType: 1,
      publicKey: p2wpkh.publicKey,
    });
  });

  it("reads P2WPKH nested in P2SH from the one output it spends", () => {
    const [signature] = extractSignatures(p2shP2wpkh.transaction, {
      index: 0,
      spent: p2shP2wpkh.spent,
    });
    expect(signature?.z).toBe(p2shP2wpkh.sighash);
    expect(signature?.publicKey).toBe(p2shP2wpkh.publicKey);
  });

  it("reads all six hash types of the BIP143 6-of-6 and names each signer", () => {
    const signatures = extractSignatures(p2shP2wsh.transaction, {
      index: 0,
      spent: p2shP2wsh.spent,
    });
    expect(signatures.map(({ hashType, z, publicKey }) => [hashType, z, publicKey])).toEqual(
      p2shP2wsh.signatures,
    );
  });

  it.each(taproot.inputs)("reads the Taproot key path of BIP341 input $index", (input) => {
    const [signature] = extractSignatures(taproot.signed, {
      index: input.index,
      spent: taproot.spent,
    });
    expect(signature).toMatchObject({
      type: "schnorr",
      hashType: input.hashType,
      z: input.sighash,
      publicKey: taproot.spent[input.index]?.script.slice(4),
    });
  });

  it("takes the one spent output of an ANYONECANPAY Taproot input", () => {
    const input = taproot.inputs.find((each) => each.hashType === 0x83);
    if (input === undefined) throw new Error("missing input");
    const spent = taproot.spent.filter((_output, index) => index === input.index);
    const [signature] = extractSignatures(taproot.signed, { index: input.index, spent });
    expect(signature?.z).toBe(input.sighash);
  });

  it("reads loose DER from 2012, whose shared r gives the key away", () => {
    const { transaction, spent, r, publicKey } = reusedNonce2012;
    const [first, second] = [0, 1].flatMap((index) =>
      extractSignatures(transaction, { index, spent }),
    );
    if (first === undefined || second === undefined) throw new Error("missing signature");
    expect([first, second]).toMatchObject([
      { r, publicKey },
      { r, publicKey },
    ]);
    expect(first.z).not.toBe(second.z);
    const recovered = multiplyGenerator(recoverReusedNonce([first, second]).privateKey, {
      compressed: false,
    });
    expect(recovered).toBe(publicKey);
  });

  it("reads long form DER lengths, as Core's lax parser does before BIP66", () => {
    const { transaction, spent } = reusedNonce2012;
    const [original] = extractSignatures(transaction, { index: 0, spent });
    if (original === undefined) throw new Error("missing signature");
    const [, publicKey] = scriptPushes(unsigned2012.inputs[0]?.scriptSig ?? new Uint8Array());
    const der = `308147028120${original.r}02820020${original.s}01`;
    const stretched = withScriptSig(`4b${der}41${publicKey?.toHex()}`);
    expect(extractSignatures(stretched, { index: 0, spent })).toEqual([original]);
  });

  it("drops a signature over 75 bytes from the script code under OP_PUSHDATA1", () => {
    const tail = `7521${disposableKey.publicKey}ac`;
    const signature = signCode(tail, disposableKey.privateKey);
    const der = `3082004802820020${signature.slice(0, 64)}02820020${signature.slice(64)}01`;
    const push = `4c4d${der}`;
    const [read] = extractSignatures(withScriptSig(push), {
      index: 0,
      spent: [{ script: `${push}${tail}`, value: 130_000 }],
    });
    expect(read?.publicKey).toBe(disposableKey.publicKey);
  });

  it("drops only the signature OP_CHECKSIG checks from the script code", () => {
    const checks = `21${keyA}ad21${keyB}ac`;
    const first = signInput(`75${checks}`, secrets[0]);
    const script = `47${first}75${checks}`;
    const second = signInput(script, secrets[1]);
    const signatures = extractSignatures(withScriptSig(`47${second}47${first}`), {
      index: 0,
      spent: [{ script, value: 130_000 }],
    });
    expect(signatures.map((signature) => signature.publicKey)).toEqual([keyB, keyA]);
  });

  it("reads a bare multisig whose script code holds no signature", () => {
    const multisig = `5221${keyA}21${keyB}52ae`;
    const [first, second] = secrets.map((secret) => signInput(multisig, secret));
    const signatures = extractSignatures(withScriptSig(`0047${first}47${second}`), {
      index: 0,
      spent: [{ script: multisig, value: 130_000 }],
    });
    expect(signatures.map((signature) => signature.publicKey)).toEqual([keyA, keyB]);
  });

  it("refuses a signature pushed beside OP_CHECKMULTISIG, whose operands only execution knows", () => {
    const multisig = `5121${keyA}51ae`;
    const extra = signInput(`75${multisig}`, secrets[1]);
    const script = `47${extra}75${multisig}`;
    const real = signInput(script, secrets[0]);
    expect(() =>
      extractSignatures(withScriptSig(`0047${real}47${extra}`), {
        index: 0,
        spent: [{ script, value: 130_000 }],
      }),
    ).toThrow("depends on execution");
  });

  it("keeps a signature no key verifies and leaves its key out", () => {
    const { spent } = reusedNonce2012;
    const foreign = signInput("51", secrets[0]);
    const [signature] = extractSignatures(withScriptSig(`47${foreign}`), { index: 0, spent });
    expect(signature).toMatchObject({ type: "ecdsa", hashType: 1 });
    expect(signature).not.toHaveProperty("publicKey");
  });

  it("finds the signer among hundreds of keys and names the form the script holds", () => {
    const others = Array.from({ length: 250 }, (_, index) =>
      multiplyGenerator((index + 3).toString(16).padStart(64, "0")),
    );
    const full = multiplyGenerator(secrets[1], { compressed: false });
    const script = `${others.map((key) => `21${key}75`).join("")}41${full}ac`;
    const [signature] = extractSignatures(withScriptSig(`47${signInput(script, secrets[1])}`), {
      index: 0,
      spent: [{ script, value: 130_000 }],
    });
    expect(signature?.publicKey).toBe(full);
  });

  /* Consensus takes these keys, only relay policy bans them. */
  it("names a hybrid key, and none whose prefix tells the wrong parity of y", () => {
    const full = multiplyGenerator(secrets[1], { compressed: false });
    const prefix = keyB.startsWith("02") ? "06" : "07";
    const spendWith = (key: string) => {
      const script = `41${key}ac`;
      return extractSignatures(withScriptSig(`47${signInput(script, secrets[1])}`), {
        index: 0,
        spent: [{ script, value: 130_000 }],
      });
    };
    expect(spendWith(`${prefix}${full.slice(2)}`)[0]?.publicKey).toBe(`${prefix}${full.slice(2)}`);
    const wrong = prefix === "06" ? "07" : "06";
    expect(spendWith(`${wrong}${full.slice(2)}`)[0]).not.toHaveProperty("publicKey");
  });

  it("refuses more items than a stack can hold before it hashes for each of them", () => {
    const { spent } = reusedNonce2012;
    const tiny = "09300602010102010101";
    expect(extractSignatures(withScriptSig(tiny), { index: 0, spent })).toHaveLength(1);
    expect(() => extractSignatures(withScriptSig(tiny.repeat(1001)), { index: 0, spent })).toThrow(
      "over the 1000 consensus lets a stack hold",
    );
  });

  it("answers an unsigned input with no signatures", () => {
    for (const input of taproot.inputs) {
      expect(
        extractSignatures(taproot.unsigned, { index: input.index, spent: taproot.spent }),
      ).toEqual([]);
    }
    const signed = decode(p2shP2wsh.transaction);
    const unsigned = encode({
      ...signed,
      inputs: signed.inputs.map((input) => ({
        ...input,
        scriptSig: new Uint8Array(),
        witness: [],
      })),
    });
    expect(extractSignatures(unsigned, { index: 0, spent: p2shP2wsh.spent })).toEqual([]);
    const native = [{ script: `0020${"00".repeat(32)}`, value: 1 }];
    expect(extractSignatures(unsigned, { index: 0, spent: native })).toEqual([]);
  });

  it("refuses arguments that don't fit the transaction", () => {
    const { transaction, spent } = reusedNonce2012;
    const read = (options: Parameters<typeof extractSignatures>[1]) => () =>
      extractSignatures(transaction, options);
    expect(() => extractSignatures("0x00", { index: 0, spent })).toThrow(TypeError);
    expect(() => extractSignatures("00", { index: 0, spent })).toThrow("Transaction ends early");
    for (const index of [2, -1, 0.5]) expect(read({ index, spent })).toThrow("0 to 1");
    expect(read({ index: 0, spent: [] })).toThrow("one spent output");
    expect(read({ index: 0, spent: [...spent, ...spent] })).toThrow("one spent output");
    expect(read({ index: 0, spent: [{ script: "zz", value: 0 }] })).toThrow(
      "Spent output 0 script must be hex without 0x",
    );
    for (const value of [-1, 1.5, 2n ** 64n]) {
      expect(read({ index: 0, spent: [{ script: "", value }] })).toThrow(
        "whole number of satoshis",
      );
    }
  });

  it("refuses a spend it cannot read instead of guessing a sighash", () => {
    const codeSeparator = "ab76a91470792fb74a5df745bac07df6fe020f871cbb293b88ac";
    expect(() =>
      extractSignatures(reusedNonce2012.transaction, {
        index: 0,
        spent: [{ script: codeSeparator, value: 0 }],
      }),
    ).toThrow("OP_CODESEPARATOR");
    const witnessScript = Uint8Array.fromHex(`ab21${keyA}ac`);
    const [input2012] = unsigned2012.inputs;
    if (input2012 === undefined) throw new Error("missing input");
    const separated = encode({
      ...unsigned2012,
      inputs: [{ ...input2012, scriptSig: new Uint8Array(), witness: [witnessScript] }],
    });
    expect(() =>
      extractSignatures(separated, {
        index: 0,
        spent: [{ script: `0020${sha256(witnessScript).toHex()}`, value: 1 }],
      }),
    ).toThrow("OP_CODESEPARATOR");
    const checked = withScriptSig(`47${signInput("51", secrets[0])}21${keyA}ac`);
    expect(() =>
      extractSignatures(checked, { index: 0, spent: [{ script: "51", value: 130_000 }] }),
    ).toThrow("The scriptSig checks signatures itself");
    const input = taproot.inputs.find((each) => each.hashType === 0x01);
    expect(() =>
      extractSignatures(taproot.signed, {
        index: input?.index ?? 0,
        spent: taproot.spent.slice(0, 1),
      }),
    ).toThrow("spent output of every input");
    const wrongHash = [{ script: `a914${"00".repeat(20)}87`, value: 1_000_000_000 }];
    expect(() => extractSignatures(p2shP2wpkh.transaction, { index: 0, spent: wrongHash })).toThrow(
      "does not hash to the P2SH output",
    );
    const wrongProgram = [{ script: `0020${"00".repeat(32)}`, value: 987_654_321 }];
    expect(() =>
      extractSignatures(p2shP2wsh.transaction, { index: 0, spent: wrongProgram }),
    ).toThrow("P2WSH program");
  });

  it("refuses a Taproot script path and a malformed key path signature", () => {
    const signed = decode(taproot.signed);
    const index = taproot.inputs[0].index;
    const spending = (witness: readonly Uint8Array[]): string =>
      encode({
        ...signed,
        inputs: signed.inputs.map((input, position) =>
          position === index ? { ...input, witness } : input,
        ),
      });
    const read = (witness: readonly Uint8Array[]) => () =>
      extractSignatures(spending(witness), { index, spent: taproot.spent });
    const script = Uint8Array.of(0x51);
    const control = new Uint8Array(33).fill(0xc0);
    expect(read([script, control])).toThrow("this witness is a script path");
    expect(read([script, control, Uint8Array.of(0x50)])).toThrow("this witness is a script path");
    expect(read([new Uint8Array(63)])).toThrow("A Taproot signature takes 64 bytes");
    expect(read([new Uint8Array(65)])).toThrow("a hash type other than 0");
    /* An annex needs an item before it, so a lone one is the signature even when it opens alike. */
    expect(read([new Uint8Array(64).fill(0x50)])()).toMatchObject([{ r: "50".repeat(32) }]);
  });

  it("signs the annex of a key path, the last of two witness items that opens with 0x50", () => {
    const signed = decode(taproot.signed);
    const { index, sighash } = taproot.inputs[0];
    const inputs = signed.inputs.map((input, position) =>
      position === index
        ? { ...input, witness: [...input.witness, Uint8Array.of(0x50, 0x01)] }
        : input,
    );
    const [signature] = extractSignatures(encode({ ...signed, inputs }), {
      index,
      spent: taproot.spent,
    });
    expect(signature?.z).not.toBe(sighash);
    expect(signature).not.toHaveProperty("publicKey");
  });
});
