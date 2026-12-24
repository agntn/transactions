/** Limits and names the schemas declare and the executors repeat. No imports, so it loads for free. */

/** Longest raw transaction a tool reads, 200 kB as hex. */
export const MAX_TRANSACTION_HEX_LENGTH = 400_000;

/** Longest transaction JSON the signer tool reads: the raw limit plus the field names. */
export const MAX_TRANSACTION_JSON_LENGTH = 420_000;

/** Longest script a tool reads, 10,000 bytes as hex, the most consensus lets one run. */
export const MAX_SCRIPT_HEX_LENGTH = 20_000;

/** Most spent outputs one call takes, more than the inputs of the largest standard transaction. */
export const MAX_SPENT_OUTPUTS = 3000;

/** Most hex digits all spent scripts of one call take together, as much as the transaction. */
export const MAX_SPENT_SCRIPTS_HEX_LENGTH = 400_000;

/** Longest descriptor a tool reads. A multisig of 20 xpubs with origins takes about 3,000. */
export const MAX_DESCRIPTOR_LENGTH = 16_384;

/** Most addresses of a ranged descriptor one call lists. */
export const MAX_DESCRIPTOR_ADDRESSES = 100;

/** Highest index of a normal BIP32 step. */
export const MAX_CHILD_INDEX = 0x7fff_ffff;

/**
 * Whole bytes of hex, blank edges allowed for the newline a piped file ends with. The second blank
 * run needs hex before it: two in a row backtrack for minutes over a long run of spaces.
 */
export const HEX_PATTERN = "^\\s*(?:(?:[0-9A-Fa-f]{2})+\\s*)?$";

/** Compressed or uncompressed SEC1 secp256k1 key as hex. */
export const PUBLIC_KEY_PATTERN = "^(?:0[23][0-9A-Fa-f]{64}|04[0-9A-Fa-f]{128})$";

/** Chains the script tool writes addresses for, its default first. */
export const SCRIPT_CHAINS = ["bitcoin", "bitcoincash"] as const;

/** Networks the address tools write for, their default first. */
export const NETWORKS = ["mainnet", "testnet"] as const;
