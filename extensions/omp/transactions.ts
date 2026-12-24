/** OMP extension with the transaction tools. */

import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { registerOmpTools, type OmpRenderers } from "@agntn/tools/omp";
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";

import type * as TransactionsTools from "../../dist/tools.d.mts";

const sourceModulePath = fileURLToPath(new URL("../../src/tools.ts", import.meta.url));

/**
 * Both specifiers stay literal: compiled OMP resolves bare imports only where it sees them.
 * @returns {Promise<typeof TransactionsTools>} The definitions, from the source in a checkout
 */
function loadTools(): Promise<typeof TransactionsTools> {
  return (
    existsSync(sourceModulePath) ? import("../../src/tools.ts") : import("../../dist/tools.mjs")
  ) as Promise<typeof TransactionsTools>;
}

/**
 * Registers the transaction tools; the executors load on the first call.
 * @param pi - OMP extension API
 */
export default async function transactionsExtension(pi: ExtensionAPI): Promise<void> {
  pi.setLabel("Transactions");
  const { transactionsTools, callSummaries } = await loadTools();
  const renderers = Object.fromEntries(
    Object.entries(callSummaries).map(([name, describeCall]): [string, OmpRenderers] => [
      name,
      { describeCall },
    ]),
  );
  registerOmpTools(pi, transactionsTools, { renderers });
}
