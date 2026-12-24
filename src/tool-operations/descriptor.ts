import type { ToolResult } from "@agntn/tools";
import type { Network } from "../bitcoin/address.ts";
import { parse } from "../bitcoin/descriptor/descriptor.ts";
import { MAX_CHILD_INDEX } from "../tool-contract.ts";

/** A descriptor and which of its addresses to list. */
export interface DescriptorInput {
  readonly descriptor: string;
  /** First index of a ranged descriptor. */
  readonly index?: number;
  /** Addresses of a ranged descriptor to list. */
  readonly count?: number;
  readonly network?: Network;
}

/** Outputs of a descriptor and the checksum it sums to. */
export interface DescriptorDetails {
  readonly chain: "bitcoin";
  readonly network: Network;
  readonly checksum: string;
  /** Whether the descriptor carried that checksum after #. */
  readonly checksumGiven: boolean;
  readonly ranged: boolean;
  readonly outputs: readonly {
    readonly index?: number;
    readonly address: string;
    readonly script: string;
  }[];
}

/**
 * Picks the indices to derive: from the first one on when ranged, else one without an index.
 * @param input - First index and count
 * @param ranged - Whether the descriptor has a /* step
 * @returns {(number | undefined)[]} What `derive` takes for each output
 * @throws {TypeError} When a descriptor without the step gets an index or count
 * @throws {RangeError} When the last index leaves the range of a normal step
 */
function readIndices(input: DescriptorInput, ranged: boolean): (number | undefined)[] {
  const { index, count } = input;
  if (!ranged) {
    if (index !== undefined || count !== undefined) {
      throw new TypeError("Descriptor has no /* step; leave index and count out");
    }
    return [undefined];
  }
  const first = index ?? 0;
  const length = count ?? 1;
  if (first + length - 1 > MAX_CHILD_INDEX) {
    throw new RangeError("index plus count must stay below 2^31");
  }
  return Array.from({ length }, (_, offset) => first + offset);
}

/**
 * Derives the addresses of a Bitcoin output descriptor and checks or computes its checksum.
 * @param input - Descriptor, first index and count when it is ranged, and the network
 * @returns {ToolResult<DescriptorDetails>} The checksum and the addresses
 */
export function deriveDescriptor(input: DescriptorInput): ToolResult<DescriptorDetails> {
  const { network = "mainnet" } = input;
  const text = input.descriptor.trim();
  const { checksum, ranged, derive } = parse(text, { network });
  const outputs = readIndices(input, ranged).map((index) => {
    const { address, script } = derive(index);
    return { ...(index === undefined ? {} : { index }), address, script: script.toHex() };
  });
  const checksumGiven = text.includes("#");
  const lines = [
    `Checksum: ${checksum}${checksumGiven ? ", matches the one given" : ""}`,
    ...outputs.map(
      ({ index, address }) => `${index === undefined ? "Address" : `Index ${index}`}: ${address}`,
    ),
  ];
  return {
    content: [{ type: "text", text: lines.join("\n") }],
    details: { chain: "bitcoin", network, checksum, checksumGiven, ranged, outputs },
  };
}
