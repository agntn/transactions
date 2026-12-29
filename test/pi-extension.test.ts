import { fileURLToPath } from "node:url";
import { wireSchema } from "@agntn/tools";
import type { ToolDefinition } from "@earendil-works/pi-coding-agent";
import { describe, expect, it } from "vite-plus/test";
import { transactionsTools } from "../src/tools.ts";
import { loadPiExtension } from "./fixtures/pi-host.ts";
import { evmTransactionVectors, multisigVector } from "./fixtures/vectors.ts";

const extensionPath = fileURLToPath(new URL("../extensions/pi/transactions.ts", import.meta.url));

/** A theme that keeps the text, since only the line itself matters here. */
const theme = {
  fg: (_color: string, text: string) => text,
  bold: (text: string) => text,
} as unknown as Parameters<NonNullable<ToolDefinition["renderCall"]>>[1];

/** One call per summary, and the line Pi draws for it. */
const callLines = [
  [
    "transactions_signatures_extract",
    { transaction: "aa", index: 3 },
    "Extract Signatures input 3",
  ],
  ["transactions_signer_recover", { transaction: ' {"r":"0x1"}' }, "Recover Signer JSON"],
  ["transactions_signer_recover", { transaction: "0x02aa" }, "Recover Signer raw"],
  ["transactions_solana_decode", { transaction: "AQAA" }, "Decode Solana Transaction base64"],
  [
    "transactions_script_address_get",
    { threshold: 2, publicKeys: multisigVector.keys },
    "Get Script Address 2-of-2",
  ],
  ["transactions_script_address_get", { script: "51" }, "Get Script Address script"],
  [
    "transactions_descriptor_derive",
    { descriptor: "wpkh(L4rK1yDtCWek)" },
    "Derive Descriptor Addresses wpkh",
  ],
  ["transactions_descriptor_derive", { descriptor: "L4rK1yDtCWek" }, "Derive Descriptor Addresses"],
] as const;

describe("the Pi extension", () => {
  it("registers every tool under the shared schema", async () => {
    const { tools } = await loadPiExtension(extensionPath);
    expect([...tools.keys()]).toEqual(transactionsTools.map((tool) => tool.name));
    for (const tool of transactionsTools) {
      expect(tools.get(tool.name)?.parameters).toEqual(wireSchema(tool));
    }
  });

  it("returns the details behind the text and fails a refused call", async () => {
    const host = await loadPiExtension(extensionPath);
    const tool = host.tool("transactions_signer_recover");
    const { type1 } = evmTransactionVectors;
    const run = (args: Readonly<Record<string, unknown>>) =>
      tool.execute("call-1", args, undefined, undefined, host.context);

    await expect(run({ transaction: type1.raw })).resolves.toMatchObject({
      details: { transactionType: 1, chainId: "1", address: type1.address, z: type1.z },
    });
    /** Pi records every returned value as a successful call; only a throw fails it. */
    await expect(run({ transaction: "" })).rejects.toThrow("Invalid arguments at /transaction");
  });

  it("sums a call up without printing the argument", async () => {
    const host = await loadPiExtension(extensionPath);
    for (const [name, args, line] of callLines) {
      const drawn = host.tool(name).renderCall?.(args as never, theme, {} as never);
      expect(drawn?.render(200).join("\n").trimEnd()).toBe(line);
    }
  });
});
