# @agntn/transactions

[![npm version](https://npmx.dev/api/registry/badge/version/@agntn/transactions)](https://npmx.dev/package/@agntn/transactions)
[![npm downloads](https://npmx.dev/api/registry/badge/downloads/@agntn/transactions)](https://npmx.dev/package/@agntn/transactions)
[![license](https://npmx.dev/api/registry/badge/license/@agntn/transactions)](https://npmx.dev/package/@agntn/transactions)
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/agntn/transactions)

🧾 Who signed that transaction? Read Bitcoin, EVM and Solana transactions straight from the bytes, without asking a node.

> [!CAUTION]
> **Not audited.** This code has never had a security audit. Do not use it in production, with real funds or with sensitive data. It is meant for agents, puzzles and local experiments only. It comes as is, without warranty of any kind, and the authors are not liable for any loss, as the MIT license states. Anything that matters wants an audited library.

## Why?

Try to get r, s and z out of a Bitcoin input by hand. r and s are easy. For z you rebuild the transaction by one of three recipes and hash it. Get one byte wrong and you still have 32 perfectly nice bytes. Just not the signed ones.

Here each Bitcoin signature names the public key it checks out under. No key? Then something is off, and you know it right away.

## ✨ Features

- 🔍 **r, s and z of a Bitcoin input.** Legacy, SegWit v0 and the Taproot key path.
- 🎛️ **Every sighash type.** All 500 rows of Bitcoin Core's `sighash.json` match.
- 🕰️ **Sloppy old DER.** Signatures from before BIP66 read fine. 2012 was a different time.
- 🕵️ **The sender of an EVM transaction.** From raw hex or from the JSON a node gives you. Legacy, type 1 and type 2.
- 🧯 **Edited JSON gets caught.** One changed field and the hash no longer fits. You get an error, not somebody else's address.
- 🏠 **Script addresses.** Pass a redeem script or the keys of an m-of-n. P2SH, P2WSH and the nested one arrive together. Bitcoin Cash works too.
- 🧬 **Output descriptors.** From `pkh` to `tr` with a script tree. An xpub with `/*` lists up to 100 addresses at a time.
- 🌳 **Taproot trees.** Leaf hashes, branch hashes and the output key, when you want to build one yourself.
- 🤖 **One tool per question.** Your agent finds them through MCP, Pi, OMP or the AI SDK.

## 📦 Install

```bash
pnpm add @agntn/transactions
```

You need Node.js 26 or newer.

## 🚀 First call

```bash
npx @agntn/transactions signer-recover 0xf86780862d79883d2000825208945df9b87991262f6ba471f09758cde1c0fc1de734827a69801ca088ff6cf0fefd94db46111149ae4bfc179e9b94721fffd821d38d16464b3f71d0a045e0aff800961cfce805daef7016b9b675c137a6a41a548f7b60a3484c06a33a
```

```text
Type: legacy without EIP-155, so no chain id
Hash: 0x5c504ed432cb51138bcf09aa5e8a410dd4a1e204ef84bfed1be16dfba1b22060
Public key: 04376fc429acc35e610f75b14bc96242b13623833569a5bb3d72c17be7e51da0bb58e48e2462a59897cead8ab88e78709f9d24fd6ec24d1456f43aae407a8970e4
Address: 0xA1E4380A3B1f749673E270229993eE55F35663b4
r: 88ff6cf0fefd94db46111149ae4bfc179e9b94721fffd821d38d16464b3f71d0
s: 45e0aff800961cfce805daef7016b9b675c137a6a41a548f7b60a3484c06a33a
z: 19b1e28c14f33e74b96b88eba97d4a4fc8a97638d72e972310025b7e1189b049
```

That's the first transaction Ethereum ever mined. It sent 31337 wei, obviously. No key, no config, no network.

The next ones drop `npx`. One `pnpm add -g @agntn/transactions` makes that work, or `pnpm exec` in a project. Let's visit Bitcoin in March 2012:

```bash
curl -s https://mempool.space/api/tx/9ec4bc49e828d924af1d1029cacf709431abbde46d59554b62bc270e3b29c4b1/hex |
  transactions signatures-extract - --index 0 --spent '[{"script":"76a91470792fb74a5df745bac07df6fe020f871cbb293b88ac","value":130000}]'
```

```text
Input 0: 1 signature
1. ecdsa SIGHASH_ALL
   r: d47ce4c025c35ec440bc81d99834a624875161a26bf56ef7fdc0f5d52f843ad1
   s: 44e1ff2dfd8102cf7a47c21d5c9fd5701610d04953c6836596b4fe9dd2f53e3e
   z: c0e2d0a89a348de88fda08211c70d1d7e52ccef2eb9459911bf977d587784c6e
   key: 04dbd0c61532279cf72981c3584fc32216e0127699635c2789f549e0730c059b81ae133016a69c21e23f1859a95f06d52b7bf149a8f2fe4e8535c8a829b449c5ff
```

Now ask for `--index 1`. The key and r repeat, only z changes. Somebody reused a nonce here and gave the private key away ;)

### Commands

| Command                                       | Does                                                      |
| --------------------------------------------- | --------------------------------------------------------- |
| `transactions signatures-extract <hex>`       | r, s, z and key of each signature on a Bitcoin input      |
| `transactions signer-recover <hex or json>`   | address, public key, r, s and z behind an EVM transaction |
| `transactions solana-decode <base64 or hex>`  | signers, signature checks and instructions, legacy or v0  |
| `transactions script-address-get [script]`    | addresses of a script, or of a multisig from its keys     |
| `transactions descriptor-derive <descriptor>` | addresses and checksum of a Bitcoin output descriptor     |
| `transactions mcp`                            | MCP server over stdio                                     |

A `-` reads from stdin and `--json` is for your scripts. The flags are all in `transactions <command> --help`.

## 🧠 Library

```ts
import { decode, extractSignatures, txid } from "@agntn/transactions/bitcoin";

const id = "9ec4bc49e828d924af1d1029cacf709431abbde46d59554b62bc270e3b29c4b1";
const raw = await (await fetch(`https://mempool.space/api/tx/${id}/hex`)).text();

const transaction = decode(raw);
txid(transaction).toReversed().toHex() === id; // true

const script = "76a91470792fb74a5df745bac07df6fe020f871cbb293b88ac";
const spent = [
  { script, value: 130_000 },
  { script, value: 20_000 },
];
const [first, second] = [0, 1].flatMap((index) => extractSignatures(raw, { index, spent }));
first?.r === second?.r; // true, ouch
```

Why the `toReversed()`? Explorers print a txid backwards. Here you get the bytes the way an input holds them.

`recoverSigner` waits in `@agntn/transactions/evm`. Scripts, descriptors and trees live in `bitcoin/script`, `bitcoin/descriptor` and `bitcoin/taproot`. Your bundle only gets what you import. Bitcoin's `decode` alone brings no other package along.

Pass `result.transaction[0]` from a base64 `getTransaction` reply to `decode` from `@agntn/transactions/solana`. Check `signers` and follow each instruction's `accountIndexes` into `accounts`. If a lookup table still owes you a key, take `lookupTable` and `lookupIndex` instead.

## 🤖 Agents

```bash
pi install npm:@agntn/transactions
omp install @agntn/transactions
```

```json
{
  "mcpServers": {
    "transactions": { "command": "npx", "args": ["-y", "@agntn/transactions", "mcp"] }
  }
}
```

Tools: `transactions_signatures_extract`, `transactions_signer_recover`, `transactions_solana_decode`, `transactions_script_address_get` and `transactions_descriptor_derive`. For the AI SDK take `transactionsAiTools` from `@agntn/transactions/ai`. A descriptor with a WIF or an xprv lands in the transcript, private key included. Throwaway keys only, please.

## 🚫 What this does not do

It won't sign, send or fetch anything. For Bitcoin, bring the raw hex and the outputs it spends, or let [@agntn/explorers](https://github.com/agntn/explorers) look them up. Taproot script paths and `OP_CODESEPARATOR` get a clear no. So do blob and set code transactions. Wallets and mnemonics stayed in [@agntn/keys](https://github.com/agntn/keys), where this code grew up.

## 🛠️ Development

```bash
pnpm install
pnpm build       # dist/ with every entry and the CLI, some tests start it
pnpm test        # vectors from Bitcoin Core and the BIPs, then the tools on every host
pnpm lint        # vp lint and vp fmt --check
pnpm typecheck   # sources, extensions and tests
```

## 💛 Thanks

A good part of the typing in here happened through [Claude for Open Source](https://claude.com/contact-sales/claude-for-oss) and [Codex for Open Source](https://developers.openai.com/community/codex-for-oss). Thanks, both of you.

## 📄 License

[MIT](./LICENSE)
