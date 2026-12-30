// Compares the refused addresses of src/addresses.ts with the IANA registries they were taken from.
//
//   node tools/check_address_registries.ts <directory>
//
// The directory holds four files as downloaded from https://www.iana.org/assignments/ (UPSTREAM.md has the
// URLs). The registries are not copied into this repository, so this check is not part of the gates. A file
// whose SHA-256 is not the pinned one is refused: the list in src/addresses.ts is a copy made from exactly
// these files, and a registry that has changed since needs a person to read the change.
//
// What is checked, for every row:
//   IPv4 special-purpose registry: the first and last address of every block are refused.
//   IPv6 special-purpose registry: the same, except ::ffff:0:0/96 (IPv4-mapped) and 64:ff9b::/96 (NAT64
//     well-known prefix), which are judged by the IPv4 address in their last 32 bits; each is checked with a
//     refused and an accepted IPv4 address. Every other block of /96 or shorter is also checked with 11.0.0.1
//     in its last 32 bits: it stays refused.
//   IPv6 address space registry: every row but "Global Unicast" is refused at its first and last address;
//     the Global Unicast row is 2000::/3.
//   IPv4 address space registry: every /8 designated "Multicast" or "Future use" is refused at its first and
//     last address.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { GLOBAL_UNICAST_IPV6, isRefusedAddress } from "../src/index.ts";

// Written here on its own, not taken from the code: the only two blocks judged by the IPv4 address in their
// last 32 bits (the reference's own reading of N9).
const EXPECT_JUDGED_BY_IPV4: Record<string, string> = { "::ffff:0:0/96": "::ffff:", "64:ff9b::/96": "64:ff9b::" };

const PINNED: Record<string, string> = {
  "iana-ipv4-special-registry-1.csv": "eb6a86019369dfaa928ce6122a9ffa64a60478654ea3122efd146892695d955b",
  "iana-ipv6-special-registry-1.csv": "bf56772aef97fbf9b4a27c98b8511f2bb1ba96da4b9ccc12ab203a2496faba66",
  "ipv6-address-space-1.csv": "be38eed1731858f5c48b625e4331091d56a9a56bbefc813253a97d36f66bf523",
  "ipv4-address-space.csv": "3cc77afcbc7a26c1716813a9b08c168e078f82ada22f3855d2466ba085b6d051",
};

const dir = process.argv[2];
if (dir === undefined) {
  console.log("usage: node tools/check_address_registries.ts <directory with the four IANA CSV files>");
  process.exit(2);
}

function load(name: string): string[][] {
  const bytes = readFileSync(join(dir!, name));
  const sha = createHash("sha256").update(bytes).digest("hex");
  if (sha !== PINNED[name]) {
    console.log(`FAIL: ${name} has sha256 ${sha}, not the pinned ${PINNED[name]}. The registry may have changed: read it before trusting the list.`);
    process.exit(1);
  }
  return parseCsv(bytes.toString("utf8"));
}

/** RFC 4180: quoted fields may hold commas, line breaks and doubled quotes. */
function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (quoted) {
      if (ch === '"' && text[i + 1] === '"') { field += '"'; i++; }
      else if (ch === '"') quoted = false;
      else field += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ",") { row.push(field); field = ""; }
    else if (ch === "\n") { row.push(field); rows.push(row); row = []; field = ""; }
    else if (ch !== "\r") field += ch;
  }
  if (field !== "" || row.length > 0) { row.push(field); rows.push(row); }
  return rows;
}

const v4Number = (a: string): bigint => a.split(".").reduce((acc, part) => (acc << 8n) | BigInt(part), 0n);
const v4Text = (n: bigint): string => [24n, 16n, 8n, 0n].map((s) => String((n >> s) & 0xffn)).join(".");
const v6Number = (a: string): bigint => {
  const [head, tail] = a.split("::") as [string, string | undefined];
  const h = head === "" ? [] : head.split(":");
  const t = tail === undefined || tail === "" ? [] : tail.split(":");
  const groups = tail === undefined ? h : [...h, ...new Array<string>(8 - h.length - t.length).fill("0"), ...t];
  return groups.reduce((acc, g) => (acc << 16n) | BigInt(`0x${g}`), 0n);
};
const v6Text = (n: bigint): string => Array.from({ length: 8 }, (_, i) => ((n >> BigInt(112 - 16 * i)) & 0xffffn).toString(16)).join(":");

/** The first and last address of a block written as `address/bits`. */
function ends(block: string): [string, string] {
  const [address, bitsText] = block.split("/") as [string, string];
  const bits = Number(bitsText);
  if (address.includes(":")) {
    const first = v6Number(address);
    return [v6Text(first), v6Text(first + (1n << BigInt(128 - bits)) - 1n)];
  }
  const first = v4Number(address);
  return [v4Text(first), v4Text(first + (1n << BigInt(32 - bits)) - 1n)];
}

/** A cell such as `192.0.0.0/24 [2]` or `192.0.0.170/32, 192.0.0.171/32`. */
const blocksOf = (cell: string): string[] => cell.split(",").map((b) => b.replace(/\[[0-9]+\]/g, "").trim()).filter((b) => b !== "");

let failed = 0;
let checked = 0;
const expectRefused = (address: string, why: string): void => {
  checked++;
  if (!isRefusedAddress(address)) {
    failed++;
    console.log(`FAIL: ${address} is accepted (${why})`);
  }
};

let specialV4 = 0;
for (const row of load("iana-ipv4-special-registry-1.csv").slice(1)) {
  for (const block of blocksOf(row[0]!)) {
    specialV4++;
    for (const a of ends(block)) expectRefused(a, `IPv4 special-purpose: ${block} ${row[1]}`);
  }
}

let specialV6 = 0;
let judgedByIpv4 = 0;
for (const row of load("iana-ipv6-special-registry-1.csv").slice(1)) {
  for (const block of blocksOf(row[0]!)) {
    specialV6++;
    const stem = EXPECT_JUDGED_BY_IPV4[block];
    if (stem !== undefined) {
      judgedByIpv4++;
      expectRefused(`${stem}10.0.0.1`, `${block}, carrying a refused IPv4 address`);
      checked++;
      if (isRefusedAddress(`${stem}11.0.0.1`)) { failed++; console.log(`FAIL: ${stem}11.0.0.1 is refused`); }
      continue;
    }
    for (const a of ends(block)) expectRefused(a, `IPv6 special-purpose: ${block} ${row[1]}`);
    // No other block is judged by an IPv4 address inside it: with 11.0.0.1 in the last 32 bits it stays refused.
    const [address, bitsText] = block.split("/") as [string, string];
    if (Number(bitsText) <= 96) expectRefused(v6Text(v6Number(address) | 0x0b000001n), `${block} with 11.0.0.1 in its last 32 bits`);
  }
}

let spaceV6 = 0;
let globalRows = 0;
for (const row of load("ipv6-address-space-1.csv").slice(1)) {
  const block = blocksOf(row[0]!)[0]!;
  if (row[1] === "Global Unicast") {
    globalRows++;
    if (block !== `${GLOBAL_UNICAST_IPV6[0]}/${GLOBAL_UNICAST_IPV6[1]}`) { failed++; console.log(`FAIL: Global Unicast is ${block} in the registry`); }
    continue;
  }
  spaceV6++;
  for (const a of ends(block)) {
    // ::ffff:0:0/96 lies inside ::/8; no end of a row falls in it.
    expectRefused(a, `IPv6 address space: ${block} ${row[1]}`);
  }
}
if (globalRows !== 1) { failed++; console.log(`FAIL: ${globalRows} Global Unicast rows`); }
if (judgedByIpv4 !== 2) { failed++; console.log(`FAIL: ${judgedByIpv4} of the 2 blocks judged by IPv4 were found in the registry`); }

let spaceV4 = 0;
for (const row of load("ipv4-address-space.csv").slice(1)) {
  if (row[1] !== "Multicast" && row[1] !== "Future use") continue;
  spaceV4++;
  const first = BigInt(Number.parseInt(row[0]!.split("/")[0]!, 10)) << 24n;
  for (const a of [v4Text(first), v4Text(first + 0xffffffn)]) expectRefused(a, `IPv4 address space: ${row[0]} ${row[1]}`);
}

console.log(`IPv4 special-purpose blocks: ${specialV4}; IPv6 special-purpose blocks: ${specialV6}; IPv6 address space rows other than Global Unicast: ${spaceV6}; IPv4 /8s that are Multicast or Future use: ${spaceV4}`);
if (failed > 0) {
  console.log(`FAIL: ${failed} of ${checked} addresses`);
  process.exit(1);
}
console.log(`PASS: ${checked} addresses taken from the four registries give the expected answer`);
