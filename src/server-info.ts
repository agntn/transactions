import type { McpServerInfo } from "@agntn/tools/mcp";
import { version } from "./version.ts";

/** What an MCP client shows next to the server. */
export const serverInfo = {
  name: "transactions",
  version,
  description:
    "Read Bitcoin, EVM and Solana transactions offline. Check Solana signatures and see which programs a transaction calls. Multisigs, scripts and descriptors turn into addresses. Whether anything confirmed is somebody else's question.",
} satisfies McpServerInfo;
