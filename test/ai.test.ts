import { describe, expect, it } from "vite-plus/test";
import { transactionsAiTools } from "../src/ai.ts";
import { transactionsTools } from "../src/tools.ts";
import { multisigVector } from "./fixtures/vectors.ts";

describe("the AI SDK tools", () => {
  it("answer under the names MCP uses", async () => {
    expect(Object.keys(transactionsAiTools)).toEqual(transactionsTools.map((tool) => tool.name));
    const { execute } = transactionsAiTools.transactions_script_address_get;
    const answer = await execute?.(
      { script: multisigVector.script },
      { toolCallId: "call-1", messages: [], context: undefined as never },
    );
    expect(answer).toMatchObject({ addresses: { p2wsh: multisigVector.mainnet.p2wsh } });
  });
});
