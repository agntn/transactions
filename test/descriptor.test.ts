import { describe, expect, it } from "vite-plus/test";
import { checksum, parse } from "../src/bitcoin/descriptor/index.ts";
import { descriptorVectors, multisigVector } from "./fixtures/vectors.ts";

const { generator: g, double } = descriptorVectors;
const xpub =
  "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL";
const mistypedWif = "KzoAz5CanayRKex3fSLQ2BwJpN7U52gZvxMyk78nDMHuqrUxuSJZ";
/* The key 5KYZ... of BIP383, as the uncompressed hex the BIP writes next to it. */
const uncompressedKey =
  "04a34b99f22c790c4e36b2b3c2c35a36db06226e41c692fc82b8b56ac1c540c5bd5b8dec5235a0fa8722476c7709c02559e3aa73aa03918ba2d492eea75abea235";
const uncompressedWif = "5KYZdUEo39z3FPrtuX2QbbwGnNP5zTd7yyr2SC1j299sBCnWjss";

/* The message parse throws for a descriptor, or an empty string when it parses. */
const failure = (descriptor: string): string => {
  try {
    parse(descriptor);
    return "";
  } catch (error) {
    return String(error);
  }
};

describe("Descriptor checksum", () => {
  it("matches the BIP380 vector and leaves a carried checksum out", () => {
    const { descriptor, checksum: expected } = descriptorVectors.checksum;
    expect(checksum(descriptor)).toBe(expected);
    expect(checksum(`${descriptor}#qqqqqqqq`)).toBe(expected);
  });

  it("refuses a second # and a character outside the BIP380 set", () => {
    expect(() => checksum("raw(deedbeef)##9f8spxm")).toThrow("more than one #");
    expect(() => checksum("raw(Ü)")).toThrow("outside the BIP380 set at position 5");
  });
});

describe("Descriptor outputs", () => {
  it.each(descriptorVectors.bip)("writes the BIP scripts of $descriptor", (vector) => {
    const descriptor = parse(vector.descriptor);
    expect(descriptor.ranged).toBe(vector.scripts.length > 1);
    const scripts = vector.scripts.map((_, index) =>
      descriptor.derive(descriptor.ranged ? index : undefined).script.toHex(),
    );
    expect(scripts).toEqual(vector.scripts);
  });

  it.each(descriptorVectors.core)(
    "gives Core's checksum and addresses for $descriptor",
    (vector) => {
      const network = "network" in vector ? vector.network : "mainnet";
      const descriptor = parse(vector.descriptor, { network });
      if ("checksum" in vector) expect(descriptor.checksum).toBe(vector.checksum);
      const first = "first" in vector ? vector.first : 0;
      const addresses = vector.addresses.map(
        (_, offset) => descriptor.derive(descriptor.ranged ? first + offset : undefined).address,
      );
      expect(addresses).toEqual(vector.addresses);
    },
  );

  it("sorts the keys of sortedmulti() alone, into the 2-of-2 Core knows", () => {
    const { p2sh, p2wsh } = multisigVector.mainnet;
    expect(parse(`sh(sortedmulti(2,${double},${g}))`).derive().address).toBe(p2sh);
    expect(parse(`wsh(sortedmulti(2,${double},${g}))`).derive().address).toBe(p2wsh);
    expect(parse(`wsh(multi(2,${double},${g}))`).derive().address).not.toBe(p2wsh);
  });

  /* The key hash of G on testnet: BIP173 prints the second address, Core gives the first. */
  it("writes testnet addresses of a key hash", () => {
    const options = { network: "testnet" } as const;
    expect(parse(`pkh(${g})`, options).derive().address).toBe("mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r");
    expect(parse(`wpkh(${g})`, options).derive().address).toBe(
      "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
    );
  });

  it("checks a carried checksum", () => {
    const [vector] = descriptorVectors.core;
    expect(parse(`${vector.descriptor}#${vector.checksum}`).checksum).toBe(vector.checksum);
    expect(() => parse(`${vector.descriptor}#qqqqqqqq`)).toThrow(
      `Checksum qqqqqqqq does not match the descriptor, which sums to ${vector.checksum}`,
    );
    expect(() => parse(`${vector.descriptor}#`)).toThrow("must be 8 characters of the bech32 set");
    expect(failure(`${vector.descriptor}#qqqq\u2028qqq`)).not.toContain("\u2028");
  });

  it("takes an index only when a key ends in /*", () => {
    const ranged = parse(`wpkh(${xpub}/0/*)`);
    expect(() => ranged.derive()).toThrow("Ranged descriptor needs an index");
    expect(() => ranged.derive(2 ** 31)).toThrow("from 0 to 2^31 - 1");
    expect(() => parse(`wpkh(${g})`).derive(0)).toThrow("takes no index");
  });

  it("nests a tr() tree 128 levels deep and no deeper", () => {
    const nested = (depth: number): string =>
      `tr(${g},${`{pk(${g}),`.repeat(depth)}pk(${g})${"}".repeat(depth)})`;
    expect(parse(nested(128)).derive().address).toMatch(/^bc1p/u);
    expect(() => parse(nested(129))).toThrow("deeper than 128 levels");
  });

  it.each([
    [`pk(${g})`, "pk() has no address here"],
    [`raw(00)`, "raw() has no address here"],
    [`sh(sh(pkh(${g})))`, "sh() is not allowed here"],
    [`wsh(wpkh(${g}))`, "wpkh() is not allowed here; wsh() takes pk, pkh, multi or sortedmulti"],
    [`sh(tr(${g.slice(2)}))`, "tr() is not allowed here; sh() takes wpkh, wsh, pk, pkh, multi or"],
    [`wpkh(${uncompressedKey})`, "Uncompressed keys are not allowed in segwit or Taproot"],
    [`wsh(pk(${uncompressedKey}))`, "Uncompressed keys are not allowed in segwit or Taproot"],
    [`tr(${uncompressedKey})`, "Uncompressed keys are not allowed in segwit or Taproot"],
    [`wpkh(${uncompressedWif})`, "Uncompressed keys are not allowed in segwit or Taproot"],
    [`wsh(multi_a(1,${g}))`, "multi_a() is not allowed here"],
    [`tr(${g},multi(1,${g}))`, "multi() is not allowed in a tr() tree"],
    [`tr(${g},{pk(${g})})`, "holds exactly two parts"],
    [`tr(${g},{pk(${g}),pk(${g}),pk(${g})})`, "holds exactly two parts"],
    [`tr(${g},pk(${g}),pk(${double}))`, "at most one tree"],
    [`pkh(${g},${double})`, "pkh() takes one key"],
    [`wsh(multi(0,${g}))`, "threshold must be from 1 to the number of keys, 1"],
    [`wsh(multi(1))`, "multi() takes a threshold, then 1 to 20 keys"],
    [`sh(multi(1${`,${g}`.repeat(16)}))`, "sh() script is 547 bytes, over the 520"],
    [`wpkh(${g.slice(2)})`, "x-only keys belong in tr() only"],
    [`wpkh(02${"00".repeat(32)})`, "Invalid SEC1"],
    [`wpkh(${xpub}/0h/*)`, "Hardened steps need the extended private key"],
    [`wpkh(${xpub}/*h)`, "Hardened steps need the extended private key"],
    [`wpkh(${xpub}/<0;1>/*)`, "Multipath <a;b> steps are not supported"],
    [`wpkh(${g}/0)`, "Only extended keys take derivation steps"],
    [`wpkh([deadbeef][deadbeef]${g})`, "more than one origin"],
    [`wpkh([deadbeef])`, "Key origin has no key after it"],
    [`wpkh([deadbee]${g})`, "Key origin must be [ and 8 hex characters"],
    [`wpkh([deadbeef/2147483648]${g})`, "not a number below 2^31"],
    [`wpkh([deadbeef/0h/2147483648]${g})`, "not a number below 2^31"],
    [`wpkh(${g})`.replace(")", ""), "opening bracket without its closing one"],
    [`wsh(pk(${g})))`, "closing bracket without its opening one"],
    [`wpkh(${mistypedWif})`, "Key is not hex, a mainnet WIF"],
  ])("refuses %s", (descriptor, message) => {
    expect(() => parse(descriptor)).toThrow(message);
  });

  it("refuses an xpub on testnet and a key it cannot read without echoing it", () => {
    expect(() => parse(`wpkh(${xpub})`, { network: "testnet" })).toThrow(
      "Extended key on testnet must be a tpub or tprv",
    );
    expect(failure(`pkh(${mistypedWif})`)).not.toContain(mistypedWif);
    const mistypedXpub = `${xpub.slice(0, -1)}M`;
    expect(failure(`pkh(${mistypedXpub})`)).toBe(
      "TypeError: Invalid extended key encoding or checksum",
    );
  });
});
