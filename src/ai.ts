/** `@agntn/transactions/ai`: the same tools MCP, Pi, OMP and the CLI read, for the Vercel AI SDK. */

import { toAiTools, type AiTools } from "@agntn/tools/ai";
import { transactionsTools } from "./tools.ts";

/** Every transaction tool under its MCP name. Its executor loads on the first call. */
export const transactionsAiTools: AiTools<typeof transactionsTools> =
  /* @__PURE__ */ toAiTools(transactionsTools);
