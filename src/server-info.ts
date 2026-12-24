import type { McpServerInfo } from "@agntn/tools/mcp";
import { version } from "./version.ts";

/** What an MCP client shows next to the server. */
export const serverInfo = {
  name: "transactions",
  version,
  description:
    "Raw Bitcoin and EVM transactions in, signatures and signers out. Multisigs, scripts and descriptors turn into addresses. It never asks a node, so whether anything confirmed is somebody else's question.",
} satisfies McpServerInfo;
