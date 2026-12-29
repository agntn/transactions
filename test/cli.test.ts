import { spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { describe, expect, it } from "vite-plus/test";
import { transactionsTools } from "../src/tools.ts";
import { version } from "../src/version.ts";
import { solana } from "./fixtures/solana.ts";
import {
  descriptorVectors,
  evmTransactionVectors,
  multisigVector,
  transactionVectors,
} from "./fixtures/vectors.ts";

const root = fileURLToPath(new URL("..", import.meta.url));
const switches = new Set([
  "CI",
  "FORCE_COLOR",
  "NO_COLOR",
  "NODE_DISABLE_COLORS",
  "TEST",
  "TRANSACTIONS_DIST",
]);
const env = {
  ...Object.fromEntries(Object.entries(process.env).filter(([key]) => !switches.has(key))),
  TERM: "xterm-256color",
};

/**
 * Runs the CLI from its source.
 * @param args - Words after the bin
 * @param input - What it reads from stdin
 * @returns {{ code: number | null; stderr: string; stdout: string }} How it ended
 */
function run(
  args: readonly string[],
  input = "",
): { code: number | null; stderr: string; stdout: string } {
  const { status, stderr, stdout } = spawnSync(process.execPath, ["src/cli.ts", ...args], {
    cwd: root,
    encoding: "utf8",
    env,
    input,
  });
  return { code: status, stderr, stdout };
}

describe("the transactions CLI", () => {
  const { reusedNonce2012 } = transactionVectors;
  const { type2 } = evmTransactionVectors;

  it("lists a command per tool, without colors in a pipe", () => {
    const { code, stdout } = run(["--help"]);
    expect(code).toBe(0);
    for (const command of [
      "signatures-extract",
      "signer-recover",
      "solana-decode",
      "script-address-get",
      "descriptor-derive",
      "mcp",
    ]) {
      expect(stdout).toMatch(new RegExp(`^ {2}${command} {2,}\\S`, "mu"));
    }
    expect(stdout).not.toContain("\u001B");
    expect(run(["--version"]).stdout).toBe(`${version}\n`);
  });

  it("reads a transaction from an argument or from stdin", () => {
    const spent = JSON.stringify([reusedNonce2012.spent[0]]);
    const read = (transaction: string, input?: string) =>
      run(["signatures-extract", transaction, "--index", "0", "--spent", spent], input);
    const given = read(reusedNonce2012.transaction);
    expect(given).toMatchObject({ code: 0, stderr: "" });
    expect(given.stdout).toContain(`   r: ${reusedNonce2012.r}\n`);
    expect(read("-", `${reusedNonce2012.transaction}\n`)).toEqual(given);

    const json = run(["signer-recover", "-", "--json"], `${JSON.stringify(type2.json)}\n`);
    expect(JSON.parse(json.stdout)).toMatchObject({ address: type2.address, chainId: "1" });
  });

  it("reads a Solana transaction from stdin without rounding the token amount", () => {
    const { code, stderr, stdout } = run(["solana-decode", "-", "--json"], `${solana.v0}\n`);
    expect({ code, stderr }).toEqual({ code: 0, stderr: "" });
    expect(JSON.parse(stdout)).toMatchObject({
      instructions: { 0: { transfer: { amount: "9007199254740993" } } },
      signers: [{ valid: true }, { valid: true }],
      accounts: { 8: { publicKey: null, lookupIndex: 3 } },
    });
  });

  it("builds a multisig from repeated keys and derives a descriptor", () => {
    const keys = multisigVector.keys.flatMap((key) => ["--public-keys", key]);
    const multisig = run(["script-address-get", "--threshold", "2", ...keys]);
    expect(multisig.stdout).toContain(`P2WSH: ${multisigVector.mainnet.p2wsh}\n`);
    const [plain] = descriptorVectors.core;
    expect(run(["descriptor-derive", plain.descriptor]).stdout).toBe(
      `Checksum: ${plain.checksum}\nAddress: ${plain.addresses[0]}\n`,
    );
  });

  it.each([
    [["signer-recover", ""], /^Invalid arguments at <TRANSACTION>: .+\n$/u],
    [["solana-decode", "0100"], /Solana transaction ends early\n$/u],
    [["signer-recover", "0x7e00"], /^.*type 0x7e is not an EVM transaction this reads\n$/u],
    [["nope"], /^Unknown command "nope"\nRun transactions --help for the commands\n$/u],
  ])("refuses %o without a stack trace", (args, message) => {
    const { code, stdout, stderr } = run(args);
    expect([code, stdout]).toEqual([1, ""]);
    expect(stderr).toMatch(message);
  });
});

/**
 * A hook that writes the module URLs the child loaded to a file on exit; stderr would cut them.
 * @param file - Where to write them
 * @returns {string} The hook as a data URL for `--import`
 */
function recordLoads(file: string): string {
  return `data:text/javascript,${encodeURIComponent(`
  import { writeFileSync } from "node:fs";
  import { registerHooks } from "node:module";
  const loaded = [];
  registerHooks({
    load(url, context, nextLoad) {
      loaded.push(url);
      return nextLoad(url, context);
    },
  });
  process.on("exit", () => writeFileSync(${JSON.stringify(file)}, JSON.stringify(loaded)));
`)}`;
}

const initialize = `${JSON.stringify({
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "transactions-test", version: "1.0.0" },
  },
})}\n`;

/**
 * Runs `mcp` from a built bin, answers one initialize request and tells where the server came
 * from. stdin closes after the request, so the server exits on its own.
 * @param base - Package root the bin sits in
 * @param extraEnv - Environment on top of the shared one
 * @returns {{ code: number | null; from: string; name?: string }} The exit code, where the server
 *   came from and its name in the reply
 */
function serve(
  base: string,
  extraEnv: Readonly<Record<string, string>> = {},
): { code: number | null; from: string; name?: string } {
  const record = mkdtempSync(join(tmpdir(), "transactions-loaded-"));
  const file = join(record, "loaded.json");
  try {
    const { status, stdout } = spawnSync(
      process.execPath,
      ["--import", recordLoads(file), join(base, "dist/cli.mjs"), "mcp"],
      { encoding: "utf8", env: { ...env, ...extraEnv }, input: initialize, timeout: 20_000 },
    );
    const urls = JSON.parse(readFileSync(file, "utf8")) as string[];
    const source = urls.includes(pathToFileURL(join(base, "src/mcp.ts")).href);
    const name = /"serverInfo":\{"name":"([^"]+)"/u.exec(stdout)?.[1];
    return { code: status, from: source ? "source" : "bundle", name };
  } finally {
    rmSync(record, { recursive: true, force: true });
  }
}

/**
 * Connects a client to the `mcp` command of a built bin.
 * @param base - Package root the bin sits in
 * @param session - The protocol a client opens with and the environment of the server
 * @returns {Promise<Client>} The connected client
 */
async function connect(
  base: string,
  session: {
    readonly mode: "legacy" | { readonly pin: string };
    readonly env?: Readonly<Record<string, string>>;
  },
): Promise<Client> {
  const client = new Client(
    { name: "transactions-test", version: "1.0.0" },
    { versionNegotiation: { mode: session.mode } },
  );
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [join(base, "dist/cli.mjs"), "mcp"],
      env: { ...env, ...session.env },
      stderr: "ignore",
    }),
  );
  return client;
}

/** Both builds of `transactions mcp`, each met by a 2026 client and by a 2025 one. */
const sessions = [
  { client: "2026", from: "source", env: {}, mode: { pin: "2026-07-28" }, era: /^2026-07-28$/u },
  {
    client: "2026",
    from: "bundle",
    env: { TRANSACTIONS_DIST: "1" },
    mode: { pin: "2026-07-28" },
    era: /^2026-07-28$/u,
  },
  { client: "2025", from: "source", env: {}, mode: "legacy", era: /^2025-/u },
  {
    client: "2025",
    from: "bundle",
    env: { TRANSACTIONS_DIST: "1" },
    mode: "legacy",
    era: /^2025-/u,
  },
] as const;

const recover = {
  name: "transactions_signer_recover",
  arguments: { transaction: evmTransactionVectors.type2.raw },
};

/** What every call gets once `src/` changed under the server. */
const refused = {
  isError: true,
  content: [{ text: "src/ changed under this server, restart it to load the new code" }],
};

/** The line of the signer executor that starts its work, for a copy to put code in front of. */
const firstStep = "  const signer = recoverSigner(";

/**
 * Serves a checkout copy of the package and hands a client of it to a check.
 * @param check - What to do with the copy and the client
 * @param patches - Rewrites of files under `src/`, keyed by their path there
 */
async function inCheckout(
  check: (
    checkout: string,
    client: Readonly<Pick<Client, "callTool" | "listTools">>,
  ) => Promise<void>,
  patches: Readonly<Record<string, (source: string) => string>> = {},
): Promise<void> {
  const checkout = mkdtempSync(join(tmpdir(), "transactions-cli-"));
  try {
    for (const entry of ["dist", "src", "package.json"]) {
      cpSync(join(root, entry), join(checkout, entry), { recursive: true });
    }
    symlinkSync(join(root, "node_modules"), join(checkout, "node_modules"), "dir");
    for (const [file, patch] of Object.entries(patches)) {
      const path = join(checkout, "src", file);
      const source = readFileSync(path, "utf8");
      const patched = patch(source);
      if (patched === source) throw new Error(`the patch of ${file} changed nothing`);
      writeFileSync(path, patched);
    }
    const client = await connect(checkout, { mode: "legacy" });
    try {
      await check(checkout, client);
    } finally {
      await client.close();
    }
  } finally {
    rmSync(checkout, { recursive: true, force: true });
  }
}

describe.skipIf(!existsSync(join(root, "dist/cli.mjs")))("transactions mcp from the bin", () => {
  it("serves the live source in a checkout and the bundle on request", () => {
    expect(serve(root)).toEqual({ code: 0, from: "source", name: "transactions" });
    expect(serve(root, { TRANSACTIONS_DIST: "1" })).toEqual({
      code: 0,
      from: "bundle",
      name: "transactions",
    });
  });

  it.each(sessions)(
    "answers a $client client from the $from",
    async ({ env: extra, mode, era }) => {
      const client = await connect(root, { mode, env: extra });
      try {
        expect(client.getNegotiatedProtocolVersion()).toMatch(era);
        const { tools } = await client.listTools();
        expect(tools.map((tool) => tool.name)).toEqual(transactionsTools.map((tool) => tool.name));
        const answer = await client.callTool(recover);
        expect(answer.isError).not.toBe(true);
        expect(JSON.stringify(answer.content)).toContain(evmTransactionVectors.type2.address);
      } finally {
        await client.close();
      }
    },
  );

  it("keeps the bundle when Node is told to strip no types", () => {
    expect(serve(root, { NODE_OPTIONS: "--no-strip-types" })).toMatchObject({
      code: 0,
      from: "bundle",
    });
  });

  it.each(sessions.filter(({ client }) => client === "2026"))(
    "keeps a 2026 session after a bare notification, from the $from",
    ({ env: extra }) => {
      const meta = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": { name: "transactions-test", version: "1.0.0" },
        "io.modelcontextprotocol/clientCapabilities": {},
      };
      const lines = [
        { jsonrpc: "2.0", id: 1, method: "server/discover", params: { _meta: meta } },
        { jsonrpc: "2.0", method: "notifications/roots/list_changed", params: {} },
        { jsonrpc: "2.0", id: 2, method: "tools/call", params: { ...recover, _meta: meta } },
      ];
      const { stdout } = spawnSync(process.execPath, [join(root, "dist/cli.mjs"), "mcp"], {
        encoding: "utf8",
        env: { ...env, ...extra },
        input: lines.map((line) => `${JSON.stringify(line)}\n`).join(""),
        timeout: 20_000,
      });
      const replies = stdout
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as { readonly id?: unknown });
      expect(replies.find((reply) => reply.id === 2)).toMatchObject({
        result: { resultType: "complete" },
      });
    },
  );

  it("keeps the bundle when the package sits under node_modules", () => {
    /** Node refuses to strip types there, so a copy that ships `src` still takes the bundle. */
    const cache = join(root, "node_modules/.cache");
    mkdirSync(cache, { recursive: true });
    const nested = mkdtempSync(join(cache, "transactions-cli-"));
    try {
      for (const entry of ["dist", "src", "package.json"]) {
        cpSync(join(root, entry), join(nested, entry), { recursive: true });
      }
      expect(serve(nested)).toMatchObject({ code: 0, from: "bundle" });
    } finally {
      rmSync(nested, { recursive: true, force: true });
    }
  });

  it("refuses every call after a pull, before the tool runs", async () => {
    await inCheckout(
      async (checkout, client) => {
        await client.listTools();
        writeFileSync(join(checkout, "src/pulled.ts"), "export {};\n");
        for (const call of [recover, { name: "transactions_added", arguments: {} }]) {
          expect(await client.callTool(call)).toMatchObject(refused);
        }
        expect(existsSync(join(checkout, "ran"))).toBe(false);
      },
      {
        "tool-operations/signer.ts": (source) =>
          `import { writeFileSync } from "node:fs";\n${source.replace(
            firstStep,
            `  writeFileSync(new URL("../../ran", import.meta.url), "");\n${firstStep}`,
          )}`,
      },
    );
  });

  it("refuses after a pull that lands while src/ is still loading", async () => {
    await inCheckout(
      async (_checkout, client) => {
        expect(await client.callTool(recover)).toMatchObject(refused);
      },
      {
        "tool-contract.ts": (source) =>
          `import { writeFileSync } from "node:fs";\nwriteFileSync(new URL("./pulled.ts", import.meta.url), "export {};\\n");\n${source}`,
      },
    );
  });

  /** A lazy import may have read the pulled tree, so even an answer isn't trusted. */
  it("refuses what a call returns once a pull lands while it runs", async () => {
    await inCheckout(
      async (_checkout, client) => {
        expect(await client.callTool(recover)).toMatchObject(refused);
      },
      {
        "tool-operations/signer.ts": (source) =>
          `import { writeFileSync } from "node:fs";\n${source.replace(
            firstStep,
            `  writeFileSync(new URL("../pulled.ts", import.meta.url), "export {};\\n");\n${firstStep}`,
          )}`,
      },
    );
  });
});
