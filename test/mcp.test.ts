import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { afterEach, describe, expect, it } from "vite-plus/test";
import { createMcpServer } from "../src/mcp.ts";
import { transactionsTools } from "../src/tools.ts";
import { solana } from "./fixtures/solana.ts";
import {
  cashMultisigVector,
  descriptorVectors,
  evmTransactionVectors,
  multisigVector,
  transactionVectors,
} from "./fixtures/vectors.ts";

const openConnections: { close(): Promise<void> }[] = [];

/**
 * Connects a client to a fresh server in this process.
 * @returns {Promise<Client>} The connected client
 */
async function connectTestClient(): Promise<Client> {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const server = createMcpServer();
  const client = new Client({ name: "transactions-test", version: "1.0.0" });
  openConnections.push(client, server);
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  return client;
}

/**
 * Calls one tool and hands back its text.
 * @param name - The tool
 * @param args - Its arguments
 * @returns {Promise<{ failed: boolean; text: string }>} The answer
 */
async function call(
  name: string,
  args: Readonly<Record<string, unknown>>,
): Promise<{ failed: boolean; text: string }> {
  const client = await connectTestClient();
  const { isError, content } = await client.callTool({ name, arguments: args });
  const [block] = content;
  return { failed: isError === true, text: block?.type === "text" ? block.text : "" };
}

/**
 * Expects each set of arguments to fail with a message.
 * @param name - The tool
 * @param rows - Arguments and a part of the message they get
 */
async function expectRefusals(
  name: string,
  rows: readonly (readonly [Readonly<Record<string, unknown>>, string])[],
): Promise<void> {
  for (const [args, message] of rows) {
    const { failed, text } = await call(name, args);
    expect(failed).toBe(true);
    expect(text).toContain(message);
  }
}

afterEach(async () => {
  await Promise.all(openConnections.splice(0).map((connection) => connection.close()));
});

describe("the MCP server", () => {
  it("lists the tools as offline reads", async () => {
    const client = await connectTestClient();
    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name)).toEqual([
      "transactions_signatures_extract",
      "transactions_signer_recover",
      "transactions_solana_decode",
      "transactions_script_address_get",
      "transactions_descriptor_derive",
    ]);
    for (const { annotations, title } of tools) {
      expect(annotations).toMatchObject({ title, readOnlyHint: true, openWorldHint: false });
    }
  });

  /** An MCP client sees the description alone, and nobody promises another package is installed. */
  it("names no tool outside its own list", () => {
    const own = new Set<string>(transactionsTools.map((tool) => tool.name));
    const texts = JSON.stringify(transactionsTools);
    const named = texts.match(/\b(?:keys|curves|chains|signatures|transactions)_[a-z0-9_]+/gu);
    expect(named?.filter((name) => !own.has(name))).toEqual([]);
  });
});

describe("transactions_signatures_extract", () => {
  const name = "transactions_signatures_extract";
  const { reusedNonce2012, p2shP2wsh, taproot } = transactionVectors;

  it("gives r, s, z and the key of a signature", async () => {
    const { transaction, spent, r, publicKey } = reusedNonce2012;
    const { failed, text } = await call(name, { transaction, index: 0, spent: [spent[0]] });
    expect(failed).toBe(false);
    expect(text).toBe(
      [
        "Input 0: 1 signature",
        "1. ecdsa SIGHASH_ALL",
        `   r: ${r}`,
        "   s: 44e1ff2dfd8102cf7a47c21d5c9fd5701610d04953c6836596b4fe9dd2f53e3e",
        "   z: c0e2d0a89a348de88fda08211c70d1d7e52ccef2eb9459911bf977d587784c6e",
        `   key: ${publicKey}`,
      ].join("\n"),
    );
  });

  it("names each hash type", async () => {
    const { transaction, spent } = p2shP2wsh;
    const { text } = await call(name, { transaction, index: 0, spent });
    expect(text.match(/^\d\. .+$/gmu)).toEqual([
      "1. ecdsa SIGHASH_ALL",
      "2. ecdsa SIGHASH_NONE",
      "3. ecdsa SIGHASH_SINGLE",
      "4. ecdsa SIGHASH_ALL|ANYONECANPAY",
      "5. ecdsa SIGHASH_NONE|ANYONECANPAY",
      "6. ecdsa SIGHASH_SINGLE|ANYONECANPAY",
    ]);
    const index = taproot.inputs.find((input) => input.hashType === 0)?.index;
    const schnorr = await call(name, {
      transaction: taproot.signed,
      index,
      spent: taproot.spent,
    });
    expect(schnorr.text).toContain("1. schnorr SIGHASH_DEFAULT");
    const { index: unsigned } = taproot.inputs[0];
    const none = await call(name, {
      transaction: taproot.unsigned,
      index: unsigned,
      spent: taproot.spent,
    });
    expect(none).toEqual({
      failed: false,
      text: `Input ${unsigned} carries no signature, or none this tool reads`,
    });
  });

  it("gives ECDSA no name for a hash type of 0, which only Taproot has", async () => {
    const { transaction, spent } = reusedNonce2012;
    const [signed, zero, joined] = ["01", "00", "80"].map((hashType) =>
      transaction.replace("014104dbd0", `${hashType}4104dbd0`),
    );
    expect(signed).toBe(transaction);
    const untyped = await call(name, { transaction: zero, index: 0, spent });
    expect(untyped.text).toContain("1. ecdsa hash type 0x00\n");
    const alone = await call(name, { transaction: joined, index: 0, spent });
    expect(alone.text).toContain("1. ecdsa hash type 0x80\n");
  });

  it("reads hex that ends in the newline a pipe adds", async () => {
    const { transaction, spent } = reusedNonce2012;
    const [output] = spent;
    const padded = await call(name, {
      transaction: `${transaction}\n`,
      index: 0,
      spent: [{ ...output, script: ` ${output.script}\n` }],
    });
    expect(padded).toEqual(await call(name, { transaction, index: 0, spent }));
  });

  /** A pattern with two blank runs in a row took 15 seconds here, and every other call waited. */
  it("turns down a long run of blanks at once", async () => {
    const blank = `${" ".repeat(100_000)}x`;
    const { text } = await call(name, { transaction: blank, index: 0, spent: [] });
    expect(text).toContain("Invalid arguments at /transaction");
  });

  it("refuses arguments it cannot read", async () => {
    const { transaction, spent } = reusedNonce2012;
    const wide = { script: "ab".repeat(10_000), value: 1 };
    await expectRefusals(name, [
      [{ transaction, index: 2, spent }, "Index must be an input of the transaction, 0 to 1"],
      [{ transaction, index: 0, spent: [...spent, ...spent] }, "one spent output for each"],
      [{ transaction: "0x00", index: 0, spent }, "Invalid arguments at /transaction"],
      [{ transaction, index: 0, spent: [] }, "Invalid arguments at /spent"],
      [{ transaction, index: 0, spent: [{ script: "", value: 1, extra: 1 }] }, "Invalid arguments"],
      [{ transaction, index: 0.5, spent }, "Invalid arguments at /index"],
      [
        { transaction, index: 0, spent: Array.from({ length: 21 }, () => wide) },
        "spent scripts together take at most 400000 hex digits",
      ],
    ]);
  });
});

describe("transactions_solana_decode", () => {
  const name = "transactions_solana_decode";

  it("connects an instruction to its unresolved account without making up a key", async () => {
    const { failed, text } = await call(name, { transaction: solana.unsigned });
    expect(failed).toBe(false);
    expect(text).toContain("Signature (invalid)");
    expect(text).toContain(`Account 2 (readonly): unresolved: ${solana.table}[0]`);
    expect(text).toContain(`Instruction 0: ${solana.program} [2] data: empty`);
  });

  it("checks a signature over the hex input and names the transfer", async () => {
    const transaction = Uint8Array.fromBase64(solana.legacy).toHex();
    const { failed, text } = await call(name, { transaction });
    expect(failed).toBe(false);
    expect(text).toContain(`Account 0 (writable): ${solana.payer}`);
    expect(text).toContain("Signature (valid)");
    expect(text).toContain("[0, 1] System.Transfer: 3750000 lamports");
  });

  it("refuses a truncated packet and an oversized one", async () => {
    await expectRefusals(name, [
      [{ transaction: "0100" }, "ends early"],
      [{ transaction: "01".repeat(1233) }, "1232 bytes"],
      [{ transaction: "01".repeat(1235) }, "Invalid arguments"],
    ]);
  });
});

describe("transactions_signer_recover", () => {
  const name = "transactions_signer_recover";
  const { preEip155, eip155, type2 } = evmTransactionVectors;

  it("gives the signer of raw hex and of JSON", async () => {
    const raw = await call(name, { transaction: type2.raw });
    expect(raw).toEqual({
      failed: false,
      text: [
        "Type: 2 (EIP-1559), chain 1",
        `Hash: ${type2.hash}`,
        `Public key: ${type2.publicKey}`,
        `Address: ${type2.address}`,
        `r: ${type2.json.r.slice(2)}`,
        `s: ${type2.json.s.slice(2)}`,
        `z: ${type2.z}`,
      ].join("\n"),
    });
    for (const result of [type2.json, type2.raw]) {
      const response = JSON.stringify({ jsonrpc: "2.0", id: 1, result });
      expect(await call(name, { transaction: response })).toEqual(raw);
    }
    const json = await call(name, { transaction: ` ${JSON.stringify(type2.json)}\n` });
    expect(json).toEqual(raw);
  });

  it("names the rule a legacy transaction follows", async () => {
    const before = await call(name, { transaction: preEip155.raw });
    expect(before.text).toMatch(/^Type: legacy without EIP-155, so no chain id\n/u);
    const after = await call(name, { transaction: eip155.raw });
    expect(after.text).toMatch(/^Type: legacy with EIP-155, chain 1\n/u);
  });

  it("refuses arguments it cannot read", async () => {
    await expectRefusals(name, [
      [{ transaction: `0x03${type2.raw.slice(4)}` }, "Type 3 blob transactions are not supported"],
      [{ transaction: JSON.stringify({ ...type2.json, value: "0x1" }) }, "not the stated hash"],
      [{ transaction: '{"nonce":' }, "Transaction JSON does not parse"],
      [{ transaction: "{}" }, "nonce must be a 0x hex quantity"],
      [{ transaction: '{"jsonrpc":"2.0","id":1,"result":null}' }, "Transaction must be raw hex or"],
      [{ transaction: "" }, "Invalid arguments at /transaction"],
      [{ transaction: type2.raw, json: "{}" }, "Invalid arguments"],
      [{ transaction: "00".repeat(200_001) }, "Transaction must not exceed 400000 hex digits"],
      [{ transaction: `0x${"00".repeat(200_000)}` }, "Transaction type 0x00 is not an EVM"],
      [{ transaction: `{${" ".repeat(420_000)}}` }, "Invalid arguments at /transaction"],
    ]);
  });
});

describe("transactions_script_address_get", () => {
  const name = "transactions_script_address_get";
  const { keys, script, mainnet } = multisigVector;

  it("gives every address of a multisig on both chains", async () => {
    const sorted = await call(name, {
      threshold: 2,
      publicKeys: keys.toReversed(),
      sorted: true,
    });
    expect(sorted).toEqual({
      failed: false,
      text: [
        `Script: ${script} (71 bytes)`,
        `P2SH: ${mainnet.p2sh}`,
        `P2WSH: ${mainnet.p2wsh}`,
        `P2SH-P2WSH: ${mainnet["p2sh-p2wsh"]}`,
      ].join("\n"),
    });
    const cash = await call(name, { threshold: 1, publicKeys: keys, chain: "bitcoincash" });
    expect(cash.text).toBe(
      [
        `Script: ${cashMultisigVector.script} (71 bytes)`,
        `P2SH: ${cashMultisigVector.mainnet.p2sh}`,
        `P2SH32: ${cashMultisigVector.mainnet.p2sh32}`,
      ].join("\n"),
    );
  });

  it("says why a wrapper refuses a script and still gives the others", async () => {
    const { text } = await call(name, { script: "51".repeat(521), network: "testnet" });
    expect(text.split("\n")).toEqual([
      "P2SH: none, P2SH takes a script of at most 520 bytes, this one is 521",
      expect.stringMatching(/^P2WSH: tb1q/u),
      expect.stringMatching(/^P2SH-P2WSH: 2/u),
    ]);
  });

  it("warns about uncompressed keys where SegWit exists", async () => {
    const generator =
      "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";
    const args = { threshold: 1, publicKeys: [generator] };
    expect((await call(name, args)).text).toContain("Uncompressed keys make P2WSH");
    expect((await call(name, { ...args, chain: "bitcoincash" })).text).not.toContain(
      "Uncompressed",
    );
  });

  /** Hosts that fill every optional field send an empty string or list. */
  it("takes a blank script or an empty key list as not given", async () => {
    const built = await call(name, { script: "", threshold: 2, publicKeys: keys });
    expect(built.text).toContain(mainnet.p2wsh);
    const given = await call(name, { script, publicKeys: [], sorted: false });
    expect(given.text).toContain(mainnet.p2wsh);
  });

  it("refuses arguments it cannot read", async () => {
    await expectRefusals(name, [
      [{ script, publicKeys: keys }, "Pass either script"],
      [{ threshold: 2 }, "Pass either script"],
      [{ publicKeys: keys }, "publicKeys need a threshold"],
      [{ threshold: 3, publicKeys: keys }, "threshold must be an integer from 1 to 2"],
      [{ script, sorted: true }, "threshold and sorted go with publicKeys"],
      [{ script: "0x51" }, "Invalid arguments at /script"],
      [{ threshold: 1, publicKeys: ["02"] }, "Invalid arguments at /publicKeys/0"],
      [{ script, network: "regtest" }, "must be one of mainnet, testnet"],
    ]);
  });
});

describe("transactions_descriptor_derive", () => {
  const name = "transactions_descriptor_derive";
  const [plain, , , ranged] = descriptorVectors.core;
  const wif = "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1";

  it("gives the address and says when a carried checksum matches", async () => {
    const { failed, text } = await call(name, {
      descriptor: `${plain.descriptor}#${plain.checksum}\n`,
    });
    expect(failed).toBe(false);
    expect(text).toBe(
      `Checksum: ${plain.checksum}, matches the one given\nAddress: ${plain.addresses[0]}`,
    );
  });

  it("lists a range from its first index", async () => {
    const { text } = await call(name, {
      descriptor: ranged.descriptor,
      index: ranged.first,
      count: 3,
    });
    expect(text).toBe(
      [
        `Checksum: ${ranged.checksum}`,
        ...ranged.addresses.map((address, offset) => `Index ${ranged.first + offset}: ${address}`),
      ].join("\n"),
    );
    const bare = await call(name, { descriptor: ranged.descriptor });
    expect(bare.text.split("\n")).toHaveLength(2);
    expect(bare.text).toContain("Index 0: ");
  });

  it("never repeats a private key, in an answer or in an error", async () => {
    const derived = await call(name, { descriptor: `wpkh(${wif})` });
    expect(derived.text).toContain("Address: bc1qngw83fg8dz0k749cg7k3emc7v98wy0c74dlrkd");
    expect(derived.text).not.toContain(wif);
    const mistyped = `${wif.slice(0, -1)}2`;
    const failed = await call(name, { descriptor: `wpkh(${mistyped})` });
    expect(failed.text).toContain("Key is not hex, a mainnet WIF");
    expect(failed.text).not.toContain(mistyped);
  });

  it("refuses arguments it cannot read", async () => {
    await expectRefusals(name, [
      [{ descriptor: `${plain.descriptor}#qqqqqqqq` }, "does not match the descriptor"],
      [{ descriptor: plain.descriptor, index: 1 }, "has no /* step; leave index and count out"],
      [{ descriptor: ranged.descriptor, index: 2 ** 31 - 1, count: 2 }, "below 2^31"],
      [{ descriptor: ranged.descriptor, count: 101 }, "Invalid arguments at /count"],
      [{ descriptor: `pk(${multisigVector.keys[0]})` }, "pk() has no address here"],
      [{ descriptor: "x".repeat(16_385) }, "Invalid arguments at /descriptor"],
    ]);
  });
});
