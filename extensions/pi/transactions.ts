/** Pi extension with the transaction tools. */

import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { registerPiTools, type PiRenderers } from "@agntn/tools/pi";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Text } from "@earendil-works/pi-tui";

import type * as TransactionsTools from "../../dist/tools.d.mts";

const sourceModuleUrl = new URL("../../src/tools.ts", import.meta.url);
const distributionModuleUrl = new URL("../../dist/tools.mjs", import.meta.url);

/**
 * Loads the tool definitions, from the source in a checkout and the build in the package.
 * @returns {Promise<typeof TransactionsTools>} The definitions
 */
function loadTools(): Promise<typeof TransactionsTools> {
  return import(
    existsSync(fileURLToPath(sourceModuleUrl)) ? sourceModuleUrl.href : distributionModuleUrl.href
  ) as Promise<typeof TransactionsTools>;
}

/**
 * Registers the transaction tools; the executors load on the first call.
 * @param pi - Pi extension API
 */
export default async function transactionsExtension(pi: ExtensionAPI): Promise<void> {
  const { transactionsTools, callSummaries } = await loadTools();
  const renderers = Object.fromEntries(
    Object.entries(callSummaries).map(([name, describeCall]): [string, PiRenderers] => [
      name,
      { describeCall },
    ]),
  );
  registerPiTools(pi, transactionsTools, { renderers, Text });
}
