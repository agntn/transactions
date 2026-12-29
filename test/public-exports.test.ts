import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import { build } from "vite-plus";
import { describe, expect, it } from "vite-plus/test";
import { ompToolContext, registerOmpExtension } from "./fixtures/omp-host.ts";
import { loadPiExtension } from "./fixtures/pi-host.ts";
import { multisigVector } from "./fixtures/vectors.ts";

const root = fileURLToPath(new URL("..", import.meta.url));
const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8")) as {
  readonly version: string;
  readonly files: readonly string[];
  readonly dependencies: Readonly<Record<string, string>>;
  readonly exports: Readonly<Record<string, unknown>>;
};

/** What each entry exports at runtime. */
const ENTRIES: Readonly<Record<string, readonly string[]>> = {
  "@agntn/transactions": ["bitcoin", "descriptor", "evm", "script", "solana", "taproot", "version"],
  "@agntn/transactions/bitcoin": [
    "SIGHASH_ALL",
    "SIGHASH_ANYONECANPAY",
    "SIGHASH_DEFAULT",
    "SIGHASH_NONE",
    "SIGHASH_SINGLE",
    "decode",
    "decodeWitness",
    "encode",
    "encodeWitness",
    "extractSignatures",
    "legacySighash",
    "segwitSighash",
    "taprootSighash",
    "txid",
  ],
  "@agntn/transactions/bitcoin/script": [
    "MAX_MULTISIG_KEYS",
    "MAX_P2SH_SCRIPT_SIZE",
    "MAX_P2WSH_SCRIPT_SIZE",
    "address",
    "multisig",
  ],
  "@agntn/transactions/bitcoin/descriptor": ["checksum", "parse"],
  "@agntn/transactions/bitcoin/taproot": ["branchHash", "leafHash", "outputKey"],
  "@agntn/transactions/evm": ["recoverSigner"],
  "@agntn/transactions/solana": ["decode"],
  "@agntn/transactions/ai": ["transactionsAiTools"],
  "@agntn/transactions/mcp": ["createMcpServer"],
};

/** Static and dynamic import specifiers in the built ESM. */
const IMPORT_SPECIFIER = /(?:from|import)\s*\(?\s*["']([^"']+)["']/gu;

/** Package part of a bare specifier, `@scope/name` or `name`; relative paths do not match. */
const PACKAGE_NAME = /^(?:@[^/.][^/]*\/)?[^/.][^/]*/u;

/**
 * Collects the bare specifiers a built entry reaches through relative imports.
 * @param entry - Built file to start from
 * @returns {Set<string>} The specifiers
 */
function reachedFrom(entry: string): Set<string> {
  const specifiers = new Set<string>();
  const visited = new Set<string>();
  const walk = (file: string): void => {
    if (visited.has(file)) return;
    visited.add(file);
    for (const [, specifier = ""] of readFileSync(file, "utf8").matchAll(IMPORT_SPECIFIER)) {
      if (specifier.startsWith(".")) walk(resolve(dirname(file), specifier));
      else specifiers.add(specifier);
    }
  };
  walk(entry);
  return specifiers;
}

describe("the built package", () => {
  it("lists an entry for every export", () => {
    const names = Object.keys(manifest.exports).map((path) =>
      path === "." ? "@agntn/transactions" : `@agntn/transactions${path.slice(1)}`,
    );
    expect(names.toSorted()).toEqual(Object.keys(ENTRIES).toSorted());
  });

  it.each(Object.entries(ENTRIES))(
    "exports exactly the documented names from %s",
    async (name, exported) => {
      const entry = (await import(name)) as Readonly<Record<string, unknown>>;
      expect(Object.keys(entry).toSorted()).toEqual([...exported].toSorted());
    },
  );

  it("carries its own version", async () => {
    const { version } = await import("@agntn/transactions");
    expect(version).toBe(manifest.version);
  });

  it("declares exactly the packages the built files import", () => {
    const dist = join(root, "dist");
    const files = readdirSync(dist, { recursive: true, encoding: "utf8" }).filter((file) =>
      /\.m[jt]s$/u.test(file),
    );
    const names = files
      .flatMap((file) => [...readFileSync(join(dist, file), "utf8").matchAll(IMPORT_SPECIFIER)])
      .flatMap(([, specifier = ""]) => PACKAGE_NAME.exec(specifier)?.[0] ?? [])
      .filter((name) => !name.startsWith("node:"));
    expect(new Set(names)).toEqual(new Set(Object.keys(manifest.dependencies)));
  });

  it("runs the library in a browser, so no entry reaches a Node module", () => {
    const reached = reachedFrom(fileURLToPath(import.meta.resolve("@agntn/transactions")));
    expect(reached.size).toBeGreaterThan(1);
    expect([...reached].filter((specifier) => specifier.startsWith("node:"))).toEqual([]);
  });
});

/**
 * Builds an app that imports one export and tells which packages came along.
 * @param name - Export the app imports and logs
 * @param from - Entry the export comes from
 * @returns {Promise<string[]>} The @agntn packages in the bundle, one item per install
 */
async function bundledPackages(name: string, from: string): Promise<string[]> {
  const result = await build({
    configFile: false,
    logLevel: "silent",
    plugins: [
      {
        name: "entry",
        enforce: "pre",
        resolveId: (id) => (id === "entry" ? "\0entry" : null),
        load: (id) =>
          id === "\0entry" ? `import { ${name} } from "${from}"; console.log(${name});` : null,
      },
    ],
    build: { write: false, minify: false, rollupOptions: { input: "entry" } },
  });
  const outputs = Array.isArray(result) ? result : [result];
  const modules = outputs.flatMap((output) =>
    "output" in output
      ? output.output.flatMap((chunk) => (chunk.type === "chunk" ? chunk.moduleIds : []))
      : [],
  );
  const installs = new Map(
    modules.flatMap((id) => {
      const [install, name_] = /^.*\/node_modules\/@agntn\/([^/]+)\//u.exec(id) ?? [];
      return install === undefined || name_ === undefined ? [] : [[install, name_] as const];
    }),
  );
  return [...installs.values()].toSorted();
}

describe("an app importing one export", () => {
  it.each([
    ["decode", "@agntn/transactions/bitcoin", []],
    ["txid", "@agntn/transactions/bitcoin", ["hashes"]],
    ["taprootSighash", "@agntn/transactions/bitcoin", ["hashes"]],
    ["extractSignatures", "@agntn/transactions/bitcoin", ["curves", "hashes"]],
    ["outputKey", "@agntn/transactions/bitcoin/taproot", ["curves", "hashes"]],
    ["recoverSigner", "@agntn/transactions/evm", ["curves", "encodings", "hashes"]],
    ["decode", "@agntn/transactions/solana", ["curves", "encodings", "hashes"]],
    ["multisig", "@agntn/transactions/bitcoin/script", ["curves"]],
  ])("gets %s from %s with no address or wallet code", async (name, from, packages) => {
    expect(await bundledPackages(name, from)).toEqual(packages);
  });

  /** Names alone: until every sibling pins the same versions, some come in twice. */
  it("gets wallet code with a descriptor and chain names with an address alone", async () => {
    const packages = async (name: string, entry: string) =>
      new Set(await bundledPackages(name, `@agntn/transactions/bitcoin/${entry}`));
    const forAddress = ["chains", "encodings", "hashes"];
    expect(await packages("address", "script")).toEqual(new Set(forAddress));
    expect(await packages("parse", "descriptor")).toEqual(
      new Set([...forAddress, "curves", "keys"]),
    );
  });
});

describe("the extensions with only the files npm ships", () => {
  /**
   * Copies what npm ships next to the installed dependencies and hands the copy to a check.
   * @param check - What to do with the copy
   */
  const withPackage = async (check: (copy: string) => Promise<void>): Promise<void> => {
    const copy = mkdtempSync(join(tmpdir(), "transactions-files-"));
    try {
      for (const entry of [...manifest.files, "package.json"]) {
        cpSync(join(root, entry), join(copy, entry), { recursive: true });
      }
      symlinkSync(join(root, "node_modules"), join(copy, "node_modules"), "dir");
      await check(copy);
    } finally {
      rmSync(copy, { recursive: true, force: true });
    }
  };
  const name = "transactions_script_address_get";
  const args = { script: multisigVector.script };
  const answer = { details: { addresses: { p2wsh: multisigVector.mainnet.p2wsh } } };

  it("runs a tool in Pi", async () => {
    await withPackage(async (copy) => {
      const host = await loadPiExtension(join(copy, "extensions/pi/transactions.ts"));
      await expect(
        host.tool(name).execute("packed", args, undefined, undefined, host.context),
      ).resolves.toMatchObject(answer);
    });
  });

  it("runs a tool in OMP", async () => {
    await withPackage(async (copy) => {
      const url = pathToFileURL(join(copy, "extensions/omp/transactions.ts")).href;
      const extension = (await import(/* @vite-ignore */ url)) as {
        readonly default: (pi: ExtensionAPI) => Promise<void>;
      };
      const host = await registerOmpExtension(extension.default);
      await expect(
        host.tool(name).execute("packed", args, undefined, undefined, ompToolContext),
      ).resolves.toMatchObject(answer);
    });
  });
});
