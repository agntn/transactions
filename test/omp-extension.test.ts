import { wireSchema } from "@agntn/tools";
import type { ExtensionRows, ToolDefinition } from "@oh-my-pi/pi-coding-agent";
import { describe, expect, it, vi } from "vite-plus/test";

/** Compiled OMP injects no TUI barrel, so loading it has to fail the test. */
vi.mock("@oh-my-pi/pi-coding-agent/tui", () => {
  throw new Error("The OMP host does not inject the TUI barrel");
});

import transactionsExtension from "../extensions/omp/transactions.ts";
import { transactionsTools } from "../src/tools.ts";
import {
  ompTestTheme as theme,
  ompToolContext,
  registerOmpExtension,
} from "./fixtures/omp-host.ts";
import { evmTransactionVectors, multisigVector } from "./fixtures/vectors.ts";

/**
 * Draws the call line of a tool.
 * @param tool - The registered tool
 * @param args - The arguments of the call
 * @returns {string} The rows, with the theme's calls written out
 */
function callLine(tool: ToolDefinition, args: Readonly<Record<string, unknown>>): string {
  const rows = tool.renderCall?.(args, { expanded: false, isPartial: false }, theme) as
    | ExtensionRows
    | undefined;
  return rows?.render(200).join("\n").trimEnd() ?? "";
}

/** The call line of each tool: a summary of the arguments, never a transaction or a key. */
const callLines = [
  ["transactions_signatures_extract", { transaction: "aa", index: 3 }, "input 3"],
  ["transactions_signer_recover", { transaction: ' {"r":"0x1"}' }, "JSON"],
  ["transactions_signer_recover", { transaction: "0x02aa" }, "raw"],
  ["transactions_solana_decode", { transaction: " 0x0102" }, "hex"],
  ["transactions_script_address_get", { threshold: 2, publicKeys: multisigVector.keys }, "2-of-2"],
  ["transactions_script_address_get", { script: "51" }, "script"],
  ["transactions_descriptor_derive", { descriptor: "wpkh(L4rK1yDtCWek)" }, "wpkh"],
] as const;

describe("the OMP extension", () => {
  it("registers every tool as a read under the shared schema", async () => {
    const { tools, labels } = await registerOmpExtension(transactionsExtension);
    expect(labels).toEqual(["Transactions"]);
    expect([...tools.keys()]).toEqual(transactionsTools.map((tool) => tool.name));
    for (const tool of transactionsTools) {
      expect(tools.get(tool.name)).toMatchObject({
        approval: "read",
        label: tool.title,
        parameters: wireSchema(tool),
      });
    }
  });

  it("returns the details behind the text and fails a refused call", async () => {
    const host = await registerOmpExtension(transactionsExtension);
    const recover = host.tool("transactions_signer_recover");
    const { type1 } = evmTransactionVectors;
    const run = (args: Readonly<Record<string, unknown>>) =>
      recover.execute("call-1", args, undefined, undefined, ompToolContext);

    await expect(run({ transaction: type1.raw })).resolves.toMatchObject({
      details: { transactionType: 1, chainId: "1", address: type1.address, z: type1.z },
    });
    await expect(run({ transaction: "" })).rejects.toThrow("Invalid arguments at /transaction");
  });

  it.each(callLines)("sums up %s with %o", async (name, args, summary) => {
    const definition = (await registerOmpExtension(transactionsExtension)).tool(name);
    expect(callLine(definition, args)).toBe(
      `success(status.done) accent(${definition.label}): muted(${summary})`,
    );
  });

  it("draws a call whose arguments still stream in", async () => {
    const { tools } = await registerOmpExtension(transactionsExtension);
    for (const definition of tools.values()) {
      expect(callLine(definition, {})).toContain(`accent(${definition.label})`);
      expect(callLine(definition, {})).not.toContain("undefined");
    }
  });
});
