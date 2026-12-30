// N9: the addresses the reference refuses to connect to. The list is the reference's own reading of N9.
//
// N9 says "refuse private, loopback and link-local addresses". With no provider policy every provider is
// accepted, so a sender can name any host, and this list is then the only guard against a host name that
// resolves to an address inside the relying party's own network. The reading here is therefore wide:
//
//   IPv4: refused if it lies in any block of the IANA IPv4 Special-Purpose Address Registry, whatever that
//         block's flags, or in multicast 224.0.0.0/4.
//   IPv6: an address in one of two /96 blocks is judged by the IPv4 address in its last 32 bits: the
//         IPv4-mapped form (::ffff:0:0/96), and the NAT64 well-known prefix (64:ff9b::/96; RFC 6052 section
//         2.2: at /96 the IPv4 address is in positions 96 to 127, with no reserved octet and no suffix).
//         Any other address is refused unless it lies in 2000::/3, the only space the IANA IPv6 address
//         space registry marks "Global Unicast"; inside 2000::/3 it is refused if it lies in any block of
//         the IANA IPv6 Special-Purpose Address Registry.
//   Anything that is not a plain IP address literal is refused, an address with a zone identifier included.
//
// The registries were read on 2026-12-20 (UPSTREAM.md has the URLs and hashes). This list is a copy made on
// that day; it does not follow later changes to the registries.
//
// There is still no network adapter in this repository, and real key fetching stays off.

import { isIP } from "node:net";

/** A block as `[first address, prefix length, name in the registry]`. */
export type Block = readonly [prefix: string, bits: number, name: string];

/** IANA IPv4 Special-Purpose Address Registry, every block, and multicast from the IPv4 address space registry. */
export const REFUSED_IPV4: readonly Block[] = [
  ["0.0.0.0", 8, '"This network"'],
  ["10.0.0.0", 8, "Private-Use"],
  ["100.64.0.0", 10, "Shared Address Space"],
  ["127.0.0.0", 8, "Loopback"],
  ["169.254.0.0", 16, "Link Local"],
  ["172.16.0.0", 12, "Private-Use"],
  ["192.0.0.0", 24, "IETF Protocol Assignments"],
  ["192.0.2.0", 24, "Documentation (TEST-NET-1)"],
  ["192.31.196.0", 24, "AS112-v4"],
  ["192.52.193.0", 24, "AMT"],
  ["192.88.99.0", 24, "Deprecated (6to4 Relay Anycast)"],
  ["192.168.0.0", 16, "Private-Use"],
  ["192.175.48.0", 24, "Direct Delegation AS112 Service"],
  ["198.18.0.0", 15, "Benchmarking"],
  ["198.51.100.0", 24, "Documentation (TEST-NET-2)"],
  ["203.0.113.0", 24, "Documentation (TEST-NET-3)"],
  ["224.0.0.0", 4, "Multicast"],
  ["240.0.0.0", 4, "Reserved, and Limited Broadcast"],
];

/** The only IPv6 space marked "Global Unicast" in the IANA IPv6 address space registry. */
export const GLOBAL_UNICAST_IPV6: Block = ["2000::", 3, "Global Unicast"];

/**
 * The two /96 blocks whose addresses are judged by the IPv4 address in their last 32 bits, under the IPv4
 * list above. Nothing else is judged by an address inside it: the NAT64 local-use prefix 64:ff9b:1::/48,
 * 6to4, Teredo, the IPv4-compatible and the IPv4-translated forms are refused whole.
 */
export const JUDGED_BY_IPV4: readonly Block[] = [
  ["::ffff:0:0", 96, "IPv4-mapped Address"],
  ["64:ff9b::", 96, "IPv4-IPv6 Translat. (NAT64, well-known prefix)"],
];

/**
 * IANA IPv6 Special-Purpose Address Registry, and three blocks of the IPv6 address space registry.
 * Only the last five lie inside 2000::/3; the others are refused by the 2000::/3 rule as well, and are
 * listed so that a refusal can be named.
 */
export const REFUSED_IPV6: readonly Block[] = [
  ["::", 128, "Unspecified Address"],
  ["::1", 128, "Loopback Address"],
  ["64:ff9b:1::", 48, "IPv4-IPv6 Translat. (NAT64, local use)"],
  ["100::", 64, "Discard-Only Address Block"],
  ["100:0:0:1::", 64, "Dummy IPv6 Prefix"],
  ["5f00::", 16, "Segment Routing (SRv6) SIDs"],
  ["fc00::", 7, "Unique-Local"],
  ["fe80::", 10, "Link-Local Unicast"],
  ["fec0::", 10, "Reserved by IETF (formerly site-local)"],
  ["ff00::", 8, "Multicast"],
  ["2001::", 23, "IETF Protocol Assignments"],
  ["2001:db8::", 32, "Documentation"],
  ["2002::", 16, "6to4"],
  ["2620:4f:8000::", 48, "Direct Delegation AS112 Service"],
  ["3fff::", 20, "Documentation"],
];

function ipv4Bytes(address: string): Uint8Array {
  return Uint8Array.from(address.split("."), (part) => Number(part));
}

/** The 16 bytes of an IPv6 address literal that `isIP` accepted and that has no zone identifier. */
function ipv6Bytes(address: string): Uint8Array | null {
  const halves = address.split("::");
  if (halves.length > 2) return null;
  const groupsOf = (text: string): number[] | null => {
    if (text === "") return [];
    const out: number[] = [];
    const parts = text.split(":");
    for (const [i, part] of parts.entries()) {
      if (part.includes(".")) {
        // A dotted quad stands for the last two groups.
        if (i !== parts.length - 1 || isIP(part) !== 4) return null;
        const b = ipv4Bytes(part);
        out.push((b[0]! << 8) | b[1]!, (b[2]! << 8) | b[3]!);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
        out.push(Number.parseInt(part, 16));
      }
    }
    return out;
  };
  const head = groupsOf(halves[0]!);
  const tail = halves.length === 2 ? groupsOf(halves[1]!) : [];
  if (head === null || tail === null) return null;
  const missing = 8 - head.length - tail.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return null;
  const groups = [...head, ...new Array<number>(halves.length === 2 ? missing : 0).fill(0), ...tail];
  const bytes = new Uint8Array(16);
  for (const [i, g] of groups.entries()) {
    bytes[2 * i] = g >> 8;
    bytes[2 * i + 1] = g & 0xff;
  }
  return bytes;
}

function inBlock(bytes: Uint8Array, prefix: Uint8Array, bits: number): boolean {
  const whole = bits >> 3;
  for (let i = 0; i < whole; i++) {
    if (bytes[i] !== prefix[i]) return false;
  }
  const rest = bits & 7;
  if (rest === 0) return true;
  const mask = (0xff << (8 - rest)) & 0xff;
  return (bytes[whole]! & mask) === (prefix[whole]! & mask);
}

const V4 = REFUSED_IPV4.map(([prefix, bits, name]) => ({ prefix: ipv4Bytes(prefix), bits, name: `${prefix}/${bits} ${name}` }));
const V6 = REFUSED_IPV6.map(([prefix, bits, name]) => ({ prefix: ipv6Bytes(prefix)!, bits, name: `${prefix}/${bits} ${name}` }));
const BY_V4 = JUDGED_BY_IPV4.map(([prefix, bits]) => ({ prefix: ipv6Bytes(prefix)!, bits }));
const GLOBAL_V6 = ipv6Bytes(GLOBAL_UNICAST_IPV6[0])!;

function refusalOfIpv4(bytes: Uint8Array): string | null {
  for (const block of V4) {
    if (inBlock(bytes, block.prefix, block.bits)) return block.name;
  }
  return null;
}

/**
 * Why the address may not be connected to, or null if it may. The text names the block; it belongs to this
 * implementation, not to the specification.
 */
export function addressRefusal(address: string): string | null {
  if (typeof address !== "string" || address.includes("%")) return "not a plain IP address";
  const family = isIP(address);
  if (family === 4) return refusalOfIpv4(ipv4Bytes(address));
  if (family !== 6) return "not a plain IP address";
  const bytes = ipv6Bytes(address);
  if (bytes === null) return "not a plain IP address";
  // ::ffff:0:0/96 and 64:ff9b::/96: judged by the IPv4 address in the last 32 bits.
  for (const block of BY_V4) {
    if (inBlock(bytes, block.prefix, block.bits)) return refusalOfIpv4(bytes.subarray(12));
  }
  for (const block of V6) {
    if (inBlock(bytes, block.prefix, block.bits)) return block.name;
  }
  if (!inBlock(bytes, GLOBAL_V6, GLOBAL_UNICAST_IPV6[1])) return "outside 2000::/3, the only IPv6 global unicast space";
  return null;
}

/** True if the address may not be connected to. Anything that is not an IP address is refused. */
export function isRefusedAddress(address: string): boolean {
  return addressRefusal(address) !== null;
}
