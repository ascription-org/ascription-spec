// The cases behind `vectors/refused-addresses.json`: which addresses the reference refuses to connect to
// when it fetches a provider's keys (N9).
//
// Every address and every expected answer below is written by hand; the generator never asks the code what
// to expect. For each refused block: its first and last address, and, where the next address on either side
// is not in another refused block, that neighbour, which is accepted.
//
// An accepted address here is a number next to a boundary, or space that no registry has been given. None is
// chosen for whose it is, and nothing in this repository connects to any of them.

export interface AddressCase {
  address: string;
  refused: boolean;
  about: string;
}

const cases: AddressCase[] = [];
const refused = (about: string, ...addresses: string[]): void => {
  for (const address of addresses) cases.push({ address, refused: true, about });
};
const accepted = (about: string, ...addresses: string[]): void => {
  for (const address of addresses) cases.push({ address, refused: false, about });
};

// ───────────── IPv4: every block of the IANA IPv4 Special-Purpose Address Registry, and multicast ─────────────

refused('0.0.0.0/8 "This network"', "0.0.0.0", "0.255.255.255");
accepted("next above 0.0.0.0/8", "1.0.0.0");
refused("10.0.0.0/8 Private-Use", "10.0.0.0", "10.255.255.255");
accepted("next to 10.0.0.0/8", "9.255.255.255", "11.0.0.0");
refused("100.64.0.0/10 Shared Address Space", "100.64.0.0", "100.127.255.255");
accepted("next to 100.64.0.0/10", "100.63.255.255", "100.128.0.0");
refused("127.0.0.0/8 Loopback", "127.0.0.0", "127.0.0.1", "127.255.255.255");
accepted("next to 127.0.0.0/8", "126.255.255.255", "128.0.0.0");
refused("169.254.0.0/16 Link Local", "169.254.0.0", "169.254.169.254", "169.254.255.255");
accepted("next to 169.254.0.0/16", "169.253.255.255", "169.255.0.0");
refused("172.16.0.0/12 Private-Use", "172.16.0.0", "172.31.255.255");
accepted("next to 172.16.0.0/12", "172.15.255.255", "172.32.0.0");
refused("192.0.0.0/24 IETF Protocol Assignments", "192.0.0.0", "192.0.0.255");
refused("192.0.0.0/24: two addresses inside it that the registry marks globally reachable (anycast services); the whole block is refused", "192.0.0.9", "192.0.0.10");
accepted("next to 192.0.0.0/24", "191.255.255.255", "192.0.1.0");
refused("192.0.2.0/24 Documentation (TEST-NET-1)", "192.0.2.0", "192.0.2.255");
accepted("next to 192.0.2.0/24", "192.0.1.255", "192.0.3.0");
refused("192.31.196.0/24 AS112-v4: marked globally reachable in the registry; refused as a special-purpose block", "192.31.196.0", "192.31.196.255");
accepted("next to 192.31.196.0/24", "192.31.195.255", "192.31.197.0");
refused("192.52.193.0/24 AMT: marked globally reachable in the registry; refused as a special-purpose block", "192.52.193.0", "192.52.193.255");
accepted("next to 192.52.193.0/24", "192.52.192.255", "192.52.194.0");
refused("192.88.99.0/24 Deprecated (6to4 Relay Anycast)", "192.88.99.0", "192.88.99.255");
accepted("next to 192.88.99.0/24", "192.88.98.255", "192.88.100.0");
refused("192.168.0.0/16 Private-Use", "192.168.0.0", "192.168.255.255");
accepted("next to 192.168.0.0/16", "192.167.255.255", "192.169.0.0");
refused("192.175.48.0/24 Direct Delegation AS112 Service: marked globally reachable in the registry; refused as a special-purpose block", "192.175.48.0", "192.175.48.255");
accepted("next to 192.175.48.0/24", "192.175.47.255", "192.175.49.0");
refused("198.18.0.0/15 Benchmarking", "198.18.0.0", "198.19.255.255");
accepted("next to 198.18.0.0/15", "198.17.255.255", "198.20.0.0");
refused("198.51.100.0/24 Documentation (TEST-NET-2)", "198.51.100.0", "198.51.100.255");
accepted("next to 198.51.100.0/24", "198.51.99.255", "198.51.101.0");
refused("203.0.113.0/24 Documentation (TEST-NET-3)", "203.0.113.0", "203.0.113.255");
accepted("next to 203.0.113.0/24", "203.0.112.255", "203.0.114.0");
refused("224.0.0.0/4 Multicast", "224.0.0.0", "224.0.0.251", "239.255.255.255");
accepted("next below 224.0.0.0/4", "223.255.255.255");
refused("240.0.0.0/4 Reserved", "240.0.0.0", "255.255.255.254");
refused("255.255.255.255 Limited Broadcast", "255.255.255.255");

// ───────────── IPv6: only 2000::/3 is global unicast ─────────────

refused("::/128 Unspecified Address", "::");
refused("::1/128 Loopback Address", "::1");
refused("outside 2000::/3 (::/8, Reserved by IETF)", "::2", "ff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
refused("::/96, the deprecated IPv4-compatible form: never judged by the IPv4 address it carries", "::10.0.0.1", "::11.0.0.1");
refused("::ffff:0:0:0/96, the IPv4-translated form: outside 2000::/3", "::ffff:0:11.0.0.1");
refused("64:ff9b:1::/48 NAT64, local use: refused whole", "64:ff9b:1::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff");
refused("64:ff9b:1::/48 NAT64, local use: never judged by an IPv4 address inside it (here 11.0.0.1 in the last 32 bits)", "64:ff9b:1::11.0.0.1");
refused("next to 64:ff9b::/96: one bit set above the last 32, so not in the block, with 11.0.0.1 in the last 32 bits; outside 2000::/3", "64:ff9b::1:11.0.0.1", "64:ff9b:0:1::11.0.0.1");
refused("100::/64 Discard-Only Address Block", "100::", "100::ffff:ffff:ffff:ffff");
refused("100:0:0:1::/64 Dummy IPv6 Prefix", "100:0:0:1::", "100:0:0:1:ffff:ffff:ffff:ffff");
refused("outside 2000::/3 (1000::/4, Reserved by IETF)", "1000::", "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
accepted("the first and last address of 2000::/3 outside its special-purpose blocks", "2000::", "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
refused("outside 2000::/3 (4000::/3 and above, Reserved by IETF)", "4000::", "5eff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "8000::", "e000::", "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
refused("5f00::/16 Segment Routing (SRv6) SIDs", "5f00::", "5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
refused("fc00::/7 Unique-Local", "fc00::", "fd00::1", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
refused("fe80::/10 Link-Local Unicast", "fe80::", "fe80::1", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
refused("fec0::/10 Reserved by IETF (formerly site-local)", "fec0::", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
refused("ff00::/8 Multicast", "ff00::", "ff02::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");

// ───────────── IPv6: special-purpose blocks inside 2000::/3 ─────────────

refused("2001::/23 IETF Protocol Assignments", "2001::", "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff");
refused("2001::/32 TEREDO, inside 2001::/23", "2001::1", "2001:0:ffff:ffff:ffff:ffff:ffff:ffff");
refused("2001:2::/48 Benchmarking, inside 2001::/23", "2001:2::1");
refused("2001::/23: blocks inside it that the registry marks globally reachable (anycast services, AMT, AS112-v6, ORCHIDv2, DETs); the whole block is refused", "2001:1::1", "2001:1::2", "2001:1::3", "2001:3::1", "2001:4:112::1", "2001:20::1", "2001:30::1");
accepted("next to 2001::/23", "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:200::");
refused("2001:db8::/32 Documentation", "2001:db8::", "2001:db8::1", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff");
accepted("next to 2001:db8::/32", "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db9::");
refused("2002::/16 6to4, whatever IPv4 address it carries", "2002::", "2002:b00:1::1", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
accepted("next to 2002::/16", "2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2003::");
refused("2620:4f:8000::/48 Direct Delegation AS112 Service: marked globally reachable in the registry; refused as a special-purpose block", "2620:4f:8000::", "2620:4f:8000:ffff:ffff:ffff:ffff:ffff");
accepted("next to 2620:4f:8000::/48", "2620:4f:7fff:ffff:ffff:ffff:ffff:ffff", "2620:4f:8001::");
refused("3fff::/20 Documentation", "3fff::", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff");
accepted("next to 3fff::/20", "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "3fff:1000::");
accepted("inside 2000::/3, in 3000::/5, which IANA holds and has given to no registry; the tests use this space for their simulated hosts", "3000::10", "3000::20");

// ───────────── IPv4-mapped IPv6 (::ffff:0:0/96): judged by the IPv4 address in its last 32 bits ─────────────

refused("IPv4-mapped, carrying a refused IPv4 address", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:100.64.0.1", "::ffff:169.254.169.254", "::ffff:198.18.0.1", "::ffff:224.0.0.1", "::ffff:255.255.255.255");
refused("IPv4-mapped, written in hexadecimal groups (127.0.0.1 and 10.0.0.1)", "::ffff:7f00:1", "0:0:0:0:0:ffff:a00:1", "0:0:0:0:0:FFFF:0A00:0001");
accepted("IPv4-mapped, carrying an IPv4 address that is not refused (11.0.0.1)", "::ffff:11.0.0.1", "::ffff:b00:1");

// ───────────── NAT64 well-known prefix (64:ff9b::/96): judged by the IPv4 address in its last 32 bits ─────────────

accepted("64:ff9b::/96 carrying an IPv4 address that is not refused (11.0.0.1), in both spellings", "64:ff9b::11.0.0.1", "64:ff9b::b00:1");
refused("64:ff9b::/96, first and last address: carrying 0.0.0.0 and 255.255.255.255", "64:ff9b::", "64:ff9b::ffff:ffff");
refused("64:ff9b::/96 carrying a private IPv4 address", "64:ff9b::10.0.0.1", "64:ff9b::172.16.0.1", "64:ff9b::192.168.1.1", "64:ff9b::a00:1");
refused("64:ff9b::/96 carrying a loopback IPv4 address", "64:ff9b::127.0.0.1", "64:ff9b::7f00:1");
refused("64:ff9b::/96 carrying a link-local IPv4 address (169.254.169.254, where many networks serve instance metadata)", "64:ff9b::169.254.169.254", "64:ff9b::a9fe:a9fe");
refused("64:ff9b::/96 carrying an IPv4 address in the shared address space (100.64.0.0/10)", "64:ff9b::100.64.0.1", "64:ff9b::100.127.255.255");
refused("64:ff9b::/96 carrying a multicast or reserved IPv4 address", "64:ff9b::224.0.0.1", "64:ff9b::240.0.0.1");
refused("64:ff9b::/96 carrying a benchmarking or documentation IPv4 address (192.0.2.33 is the example of RFC 6052 itself)", "64:ff9b::198.18.0.1", "64:ff9b::192.0.2.33");
accepted("64:ff9b::/96 carrying the IPv4 addresses next to 10.0.0.0/8", "64:ff9b::9.255.255.255", "64:ff9b::11.0.0.0");

// ───────────── not a plain IP address literal ─────────────

refused("not an IP address literal", "", "not-an-address", "operator.example", "localhost");
refused("an IPv4 address in a form other than four decimal numbers", "1.2.3", "011.0.0.1", "0x0b.0.0.1", "184549377", "11.0.0.1.");
refused("an address with something added", " 11.0.0.1", "11.0.0.1 ", "11.0.0.1/8", "11.0.0.1:443", "[3000::10]", "3000::10/64");
refused("an IPv6 address with a zone identifier", "fe80::1%eth0", "3000::10%1");

export function buildAddressCases(): AddressCase[] {
  const seen = new Set<string>();
  for (const c of cases) {
    if (seen.has(c.address)) throw new Error(`duplicate address ${JSON.stringify(c.address)}`);
    seen.add(c.address);
  }
  return cases;
}
