// Writes vectors/attribution-check.json from tools/cases.ts, vectors/refused-addresses.json from
// tools/address_cases.ts and vectors/key-set-reading.json from tools/key_set_cases.ts, or with --check
// compares each file with what would be written. Everything is deterministic: keys come from published labels, Ed25519 signatures are
// deterministic by definition, and ES256 signatures use RFC 6979.
//
//   node tools/generate_vectors.ts --check     compare, write nothing   (the normal use)
//   node tools/generate_vectors.ts --write     write the files          (only when cases change)

import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { buildAddressCases } from "./address_cases.ts";
import { KEY_LABELS, NAMES, buildCases } from "./cases.ts";
import { KEY_SET_BASE, KEY_SET_LABELS, buildKeySetCases } from "./key_set_cases.ts";

// The text the cases follow. The prefix is that of the working text of version 3.7.0. SPEC.md is that text
// without its internal notes and history; every rule is the same, but its own hash is different.
const SPECIFICATION = { version: "3.7.0", sha256_prefix: "f0008d57294f6bf8" } as const;

const document = {
  title: `Synthetic vectors for the attribution check (specification v${SPECIFICATION.version}, steps 1-8)`,
  status: "DRAFT. No outside cryptographic review has been made. Not for production use. SYNTHETIC. These are NOT known-answer tests: they were produced by the same repository that checks them.",
  specification: SPECIFICATION,
  draft_identifiers: {
    note: "SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s are the identifiers of draft-ietf-cose-sphincs-plus-12. They are DRAFT, PENDING REGISTRATION: not in the IANA JOSE registry. They are not rows of Appendix B: the specification lists them in informative text as pending registration, and lets an implementation offer a pending name as an experiment, off by default and outside conformance. The reference does that. A case that uses them is valid only when its policy names them, and no such case is a conformance case.",
    identifiers: ["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s"],
  },
  wire_names: { note: "The wire names of specification v3.7.0. The text is a draft: no outside cryptographic review, not for production; names and rules may change.", ...NAMES },
  keys: {
    note: "Every private key is derived from its label (UTF-8). Ed25519: SHA-256 of the label is the seed. P-256: SHA-256 of the label is the scalar. ML-DSA: SHA-256 of the label is the 32-byte seed. SLH-DSA: SHA-384 of the label is the 48-byte key generation seed. Published. Never use.",
    labels: KEY_LABELS,
  },
  how_to_read: {
    verdict: "A case passes on `expect.valid` alone. `expect.reason` is this implementation's diagnostic code, not part of the specification.",
    order: "`before` lists bundles that are accepted first, against the same store; then `bundle` is checked. `earlier`, where present, lists bundles that are checked first against the same cache and store, whatever their verdict; `expect.fetches` lists only the requests made for `bundle`.",
    keys: "`pinnedKeys` are provider keys the relying party has pinned, by issuer (`https://` plus the provider's domain); they are pins for the one identity type. `ascriptionPins` are its ascription pins: for each ascription domain, the pairs of provider (a bare domain) and type it pinned; a domain with a pin is answered by the pin alone (N19).",
    nonces: "`issuedNonces` are the nonces the relying party issued for acts and has not consumed. `noncesIssuedForOtherUses`, where present, are values it issued for something else: they are not nonces for acts and a check must not accept them (step 5).",
    fetches: "`documents` is a simulated web: what a GET of each URL answers (`status`, default 200, and `body` as text); a URL that is not listed answers 404. Every host resolves to one address that the rules do not refuse. `cachedDocuments` are documents already in the relying party's cache, by URL, with their age in seconds at `now`. `expect.fetches` lists the URLs the check requests, in order; for most cases it is empty, because both pins are held. Nothing in this repository opens a socket.",
    record: "In a record, `provider` is the provider's bare domain, `ascription` the ascription domain and `type` the identity type; `thread` and `in_reply_to` are present only when the act carries the two optional claims of N20, as claimed.",
    proofs: "`proofState` configures a SYNTHETIC, TEST-ONLY proof format (test/support/synthetic_proof_format.ts). It is not part of the specification and must never be used. The `id` of a delegator is that format's own join of issuer and user (the JSON text of the pair); the specification fixes the property of the join, not its encoding.",
    delegators: "The specification fixes no order for `delegators` or `basis`; compare them as sets.",
  },
  cases: buildCases(),
};

const addresses = {
  title: `Synthetic vectors for the addresses the reference refuses to connect to (specification v${SPECIFICATION.version}, N9)`,
  status: "DRAFT. No outside cryptographic review has been made. Not for production use. SYNTHETIC. These are NOT known-answer tests: they were produced by the same repository that checks them.",
  specification: SPECIFICATION,
  what_this_is: "N9 of the specification is provisional and says only: refuse private, loopback and link-local addresses. The list tested here is the reference's own reading of that rule, not a rule of the specification: every block of the IANA IPv4 and IPv6 Special-Purpose Address Registries, IPv4 multicast, and all IPv6 space outside 2000::/3; an address in the IPv4-mapped block (::ffff:0:0/96) or in the NAT64 well-known prefix (64:ff9b::/96) is judged by the IPv4 address in its last 32 bits; anything that is not a plain IP address literal is refused. The registries were read on 2026-12-20.",
  how_to_read: {
    verdict: "`refused` is the expected answer for `address`, given as a string exactly as a resolver might return it.",
    accepted: "An accepted address is a number next to a boundary of a refused block, or space that no registry has been given. None is chosen for whose it is. Nothing connects to any address: the repository has no network adapter, and real key fetching is off.",
  },
  cases: buildAddressCases(),
};

const keySetCases = buildKeySetCases();
const keySets = {
  title: `Synthetic vectors for reading a provider's key set (specification v${SPECIFICATION.version}, A.3)`,
  status: "DRAFT. No outside cryptographic review has been made. Not for production use. SYNTHETIC. These are NOT known-answer tests: they were produced by the same repository that checks them.",
  specification: SPECIFICATION,
  what_this_is: "Two things are tested here. First, rules of the specification (A.2 and A.3): in a fetched key set an entry that cannot be read is not a key and does not spoil the set; an entry cannot be read if it is not a JSON object or if anything in it breaks A.2's rules for JSON (a duplicate member name, a number no double can hold, a string with an unpaired surrogate, nesting more than 32 levels below its own members); an entry whose member that its row of Appendix B reads is absent, is not a string or is not the one unpadded base64url encoding of its bytes is still a key, and if it is the one the token selects the token is invalid; a pinned entry that cannot be read is refused when the list is configured, and so is a pinned key whose `alg` is a row of Appendix B and whose string member that the row reads is not such an encoding. Second, the reference's own reading, not a rule of the specification, of what the specification does not say, which is how the outer object of a key set is read: a fetched key set is refused as a whole only if it is not UTF-8, is not JSON, is not an object, has a duplicate top-level member name, or has no `keys` array.",
  keys: {
    note: "Every private key is derived from its label (UTF-8): SHA-256 of the label is the Ed25519 seed. Published. Never use. The provider's signing key is that of vectors/attribution-check.json.",
    labels: KEY_SET_LABELS,
  },
  base: {
    note: "Every case checks this one bundle. `keyFile` is the provider's key file at `{issuer}/.well-known/aauth-agent.json`; a case's `keySet` is what its `jwks_uri` answers with status 200. Nothing is fetched from a network: the documents are handed to the reference by a simulated one.",
    ...KEY_SET_BASE,
  },
  how_to_read: {
    cases: "`keySet` is the key set document as text; `keySetBase64url` is used instead where the document is not UTF-8. `expect.set` is `refused` when the document is refused as a whole, and `read` with the number of keys in it otherwise. `verdict` is the verdict on the base bundle with the provider's keys taken from that document; `reason` is this implementation's diagnostic code, not part of the specification.",
    pinned: "`entries` is the list pinned for the issuer. `configuration` says whether the list is refused when it is configured; for an accepted list, `verdict` is the verdict on the base bundle. No pinned case fetches anything.",
    not_expressible: "A pinned entry that holds a number that is not finite, or a value that is not JSON data at all, cannot be written in this file; those are covered by tests.",
  },
  cases: keySetCases.cases,
  pinned: keySetCases.pinned,
};

const files = [
  { name: "vectors/attribution-check.json", text: `${JSON.stringify(document, null, 2)}\n`, count: document.cases.length },
  { name: "vectors/refused-addresses.json", text: `${JSON.stringify(addresses, null, 2)}\n`, count: addresses.cases.length },
  { name: "vectors/key-set-reading.json", text: `${JSON.stringify(keySets, null, 2)}\n`, count: keySets.cases.length + keySets.pinned.length },
];
const pathOf = (name: string): string => fileURLToPath(new URL(`../${name}`, import.meta.url));

const mode = process.argv[2];
if (mode === "--write") {
  for (const f of files) {
    writeFileSync(pathOf(f.name), f.text);
    console.log(`wrote ${f.count} cases to ${f.name}`);
  }
} else if (mode === "--check") {
  let failed = false;
  for (const f of files) {
    let onDisk: string | null = null;
    try {
      onDisk = readFileSync(pathOf(f.name), "utf8");
    } catch {
      onDisk = null;
    }
    if (onDisk !== f.text) {
      console.log(`FAIL: ${f.name} differs from what the generator produces`);
      failed = true;
    } else {
      console.log(`PASS: ${f.name} is reproduced byte for byte (${f.count} cases)`);
    }
  }
  if (failed) process.exit(1);
} else {
  console.log("usage: node tools/generate_vectors.ts --check | --write");
  process.exit(2);
}
