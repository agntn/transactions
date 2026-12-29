/** `@agntn/transactions`: every module under its own name, plus the package version. */

export * as bitcoin from "./bitcoin/index.ts";
export * as descriptor from "./bitcoin/descriptor/index.ts";
export * as script from "./bitcoin/script/index.ts";
export * as taproot from "./bitcoin/taproot.ts";
export * as evm from "./evm/index.ts";
export * as solana from "./solana/index.ts";
export { version } from "./version.ts";
