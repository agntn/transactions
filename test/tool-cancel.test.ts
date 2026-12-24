import { invokeTool } from "@agntn/tools";
import { describe, expect, it } from "vite-plus/test";
import { signerRecoverTool } from "../src/tools.ts";
import { evmTransactionVectors } from "./fixtures/vectors.ts";

describe("cancelled calls", () => {
  it("never answers a call cancelled during the executor load", async () => {
    const cancel = new AbortController();
    const { raw } = evmTransactionVectors.type2;
    const call = invokeTool(signerRecoverTool, { transaction: raw }, { signal: cancel.signal });
    cancel.abort();
    await expect(call).rejects.toMatchObject({ name: "AbortError" });
  });
});
