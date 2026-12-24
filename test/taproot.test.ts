import { describe, expect, it } from "vite-plus/test";
import { branchHash, leafHash, outputKey } from "../src/bitcoin/taproot.ts";
import { taprootOutputs } from "./fixtures/vectors.ts";

type Tree = { readonly script: string; readonly version: number } | readonly [Tree, Tree];

const bytes = (text: string): Uint8Array => Uint8Array.fromHex(text);

/* The root of a tree, each branch hashed right to left to show that the order doesn't matter. */
const rootOf = (tree: Tree): Uint8Array =>
  "script" in tree
    ? leafHash(bytes(tree.script), tree.version)
    : branchHash(rootOf(tree[1]), rootOf(tree[0]));

describe("BIP341 output keys", () => {
  it.each(taprootOutputs)("commits $internalKey to its tree", (row) => {
    const root = "tree" in row ? rootOf(row.tree) : undefined;
    expect(root?.toHex()).toBe("root" in row ? row.root : undefined);
    const key = outputKey(bytes(row.internalKey), root);
    expect(key?.subarray(1).toHex()).toBe(row.outputKey);
    if ("parity" in row) expect(key?.[0]).toBe(2 + row.parity);
  });

  it("hashes a leaf as tapscript unless told otherwise", () => {
    const script = Uint8Array.of(0x51);
    expect(leafHash(script)).toEqual(leafHash(script, 0xc0));
    expect(leafHash(script)).not.toEqual(leafHash(script, 0xfa));
  });

  it("gives nothing for an internal key that is no point", () => {
    expect(outputKey(new Uint8Array(32).fill(0xff))).toBeUndefined();
  });
});
