# Sources and libraries

Read on 2026-12-20. No file of the sources below is in this repository. The list of refused addresses in
`src/addresses.ts` was written from the IANA registry files named below.

## Specifications

| Source | Pin | Licence | Use |
|---|---|---|---|
| AAuth Protocol 1.0, draft 00. `https://github.com/openid/aauth-protocol`, file `aauth-protocol-1_0.md` | commit `9a92f1672c500a0a64d45fa68e8995b9fac314a7`; file sha256 `fbeb830c72e8ee16ce5dc749d5aa7f2cdc63cab38441c3739f233300715c3109` | The OpenID Foundation copyright licence printed in the file (lines 3655-3659). The repository has no licence file. | The agent token and the operator key file, as the specification pins them. Cited as `L:n` (line n of that file). |
| RFC 7515, JSON Web Signature | `https://www.rfc-editor.org/rfc/rfc7515.txt`, sha256 `ecbf84674118e625…` | IETF Trust | Compact serialization; `crit`. |
| RFC 8032, EdDSA | `rfc8032.txt`, sha256 `ed63657ff3893012…` | IETF Trust | Ed25519 decoding and verification. |
| RFC 6052, IPv6 addressing of IPv4/IPv6 translators | `https://www.rfc-editor.org/rfc/rfc6052.txt`, read 2026-12-20, sha256 `f64b4695a351fe5f26698d12e8baefc609c30a8c36d259ace79d0f6e087e4bac` | IETF Trust | Where the IPv4 address sits under the NAT64 well-known prefix `64:ff9b::/96`. |
| RFC 9864, fully-specified algorithms | `rfc9864.txt`, sha256 `0f9b6dd26b3285fd…` | IETF Trust | The `Ed25519` identifier. |
| RFC 9964, ML-DSA for JOSE and COSE | `rfc9964.txt`, sha256 `8c42035b948301b1…` | IETF Trust | The `AKP` key type; sizes (lines 197-205). |
| draft-ietf-cose-sphincs-plus-12, "SLH-DSA for JOSE and COSE", 13 December 2026. **An Internet-Draft, not an RFC; its identifiers are pending registration.** | `https://www.ietf.org/archive/id/draft-ietf-cose-sphincs-plus-12.txt`, sha256 `f7ee280f56745dc4123d432bd243784217461e6993514c64ab3a07c7ea34371b` | IETF Trust | The two SLH-DSA identifiers, key and signature sizes, empty context; its appendix B.2 examples, read by `tools/check_draft_examples.ts`. |
| IETF datatracker record of that draft | `https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/doc.json`, read 2026-12-20 | | Revision 12; IESG state "Approved-announcement to be sent". |
| IANA JOSE registries | `https://www.iana.org/assignments/jose/web-signature-encryption-algorithms.csv` and `web-key-types.csv`, read 2026-12-20 | | ML-DSA rows and `AKP` present; no SLH-DSA row. |

### Address registries (for the refused-address list, the reference's own reading of N9)

Read on 2026-12-20 between 15:26 and 15:28 UTC, by anonymous HTTPS download. The files carry no date of their own.
`tools/check_address_registries.ts` takes a directory with the first four and refuses a file with another hash.

| Source | File and sha256 | Use |
|---|---|---|
| IANA IPv4 Special-Purpose Address Registry | `https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv`, `eb6a86019369dfaa928ce6122a9ffa64a60478654ea3122efd146892695d955b` | Every block is refused. |
| IANA IPv6 Special-Purpose Address Registry | `https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv`, `bf56772aef97fbf9b4a27c98b8511f2bb1ba96da4b9ccc12ab203a2496faba66` | Every block is refused, except that an address in `::ffff:0:0/96` or `64:ff9b::/96` is judged by its IPv4 address. |
| IANA Internet Protocol Version 6 Address Space | `https://www.iana.org/assignments/ipv6-address-space/ipv6-address-space-1.csv`, `be38eed1731858f5c48b625e4331091d56a9a56bbefc813253a97d36f66bf523` | Only `2000::/3` is "Global Unicast"; everything else is refused. |
| IANA IPv4 Address Space Registry | `https://www.iana.org/assignments/ipv4-address-space/ipv4-address-space.csv`, `3cc77afcbc7a26c1716813a9b08c168e078f82ada22f3855d2466ba085b6d051` | `224/8` to `239/8` are "Multicast", `240/8` to `255/8` "Future use". |
| IANA IPv6 Global Unicast Address Assignments | `https://www.iana.org/assignments/ipv6-unicast-address-assignments/ipv6-unicast-address-assignments.csv`, `65d96c4fb7bfe5e314bb5832edb2f1957cfcfe764a7d983485a4e1704011ef18` | Only to choose addresses for the tests: `3000::/5` is held by IANA and given to no registry. No code depends on it. |

### Cited by the specification in informative text only

No code here depends on these. Each was cloned anonymously and the cited file hashed at the commit the specification
names.

| Source | Pin | Licence |
|---|---|---|
| ARD. `https://github.com/ards-project/ard-spec`, file `spec/ard.md` | commit `26273d71ca20f8147d769b11477f3b135199ea25`; file sha256 `ada623d8bf58688d5f3681aa40c4c5db8ed01548ef9c2cbe1c0cc07ef090cae9` | Apache-2.0 (`LICENSE`) |
| AI Catalog. `https://github.com/Agent-Card/ai-catalog`, file `specification/ai-catalog.md` | commit `579333fa30f843e7573deab9e2b2aa6b1b28f2a2`; file sha256 `43fdd276239ca52ebc6d0d989227c005af26af7326ac8118a5b7077c5647fe3b` | Split (`LICENSE.md`): specification text CC BY 4.0, code Apache-2.0 |
| AP2. `https://github.com/google-agentic-commerce/AP2`, directory `docs/ap2/` | commit `e1ea56db72a6385bce3e5c1112b3a56ce60acb43` | Apache-2.0 |
| ERC-8004. `https://github.com/ethereum/ERCs`, file `ERCS/erc-8004.md` | commit `6c3989e32c3ece7ba84730363a2611f4c25c0f16`; file sha256 `249dc3d96ad7bbe4afd25cacd14be942eb87751abcf1608bab19a610f3c3f8a9` | CC0 1.0 (`LICENSE.md`) |

## Libraries (npm, exact versions, installed with `--ignore-scripts`)

| Package | Version | Licence | Use |
|---|---|---|---|
| `jose` | 6.3.1 | MIT | Development only: the tests use it as an independent check that it accepts the act and token of every valid vector. The check itself does not use it. The tests hand it only the members the key's row names (`kty`, `crv`, `x`, `y`, `pub`, `alg`): given a whole key, it refuses a public key whose `key_ops` lacks `verify`, and accepts one with `use: "enc"` or a `kid` (MEASURED 2026-12-23 on Node v26.12.1). |
| `@noble/curves` | 2.5.1 | MIT | The named Ed25519 checks and the Ed25519 equation (`abstract/edwards.js`), always with `zip215: false`; deterministic ES256 fixtures. ES256 itself is verified by the WebCrypto of the runtime. |
| `@noble/hashes` | 2.5.1 | MIT | Pulled in by `@noble/curves`. |
| `@noble/post-quantum` | 0.8.0 | MIT | Development only: signs the ML-DSA and SLH-DSA fixtures deterministically, makes the context and pre-hash signatures for negative tests, and is the second implementation that checks every valid SLH-DSA vector. It brings its own copies of `@noble/curves` 2.5.0 and `@noble/hashes` 2.5.0. |
| `typescript` | 7.1.2 | Apache-2.0 | Type check only (`tsc --noEmit`); development. |
| `@types/node` | 26.6.12 | MIT | Development. |

Integrity hashes are in `package-lock.json`.

Two RFCs were read for the reading of a key set, anonymously from `www.rfc-editor.org` on 2026-12-22.
Neither is copied here.

| Text | SHA-256 of the file read | What was taken from it |
|---|---|---|
| RFC 7517, JSON Web Key (`rfc7517.txt`) | `681c19b92a85068716b7e89c5815aa821bd3f11c755ff1c641b40ae9851bb33c` | Section 4: a parser rejects a JWK with duplicate member names or takes the last. Section 5: the same for the set's own names; members of the set that are not understood are ignored; keys that cannot be used should be ignored. |
| RFC 8259, JSON (`rfc8259.txt`) | `61a5378f4255c720beb2a4b4a63b29540147c140f36988bf086291989b4cd2d7` | Sections 4, 6, 8.2 and 9: names should be unique; an implementation may limit number range and nesting depth; the grammar allows an escaped unpaired surrogate. |

The pinned AAuth draft's sentence on selecting a key from a key set is at L:2371 of `aauth-protocol-1_0.md` at the
commit named above. OpenID Signature Keys, to which that draft defers for key discovery, was read on 2026-12-30 (below).

## Texts the specification names that were not read here

Two texts that sentences of the specification rest on were **not read here**, and no code depends
on them: RFC 7797 (the `b64` header parameter; the reference refuses any header that contains `b64` and does not
implement it) and RFC 7638 (the JWK thumbprint, which N11 names as one digest that can name a key; the reference
has no code for a key named by a digest). The words on what a second library does with `key_ops` are a
measurement of `jose` 6.3.1, not a reading of a specification.

## Texts the specification cites that no code depends on

The specification cites RFC 7519 section 4 (a claim that is not understood is ignored), RFC 8615
(well-known URIs) and one passage of RFC 9421; none of them is implemented or relied on here. The path
`/.well-known/ascription.json` is not registered, and nothing in this repository fetches it from a real host.
The special-use names of N19 (`invalid`, `test`, `localhost`) are implemented as the three literal labels the
specification gives; RFC 6761 was not read for the code.

Runtime used for the tests: Node v26.13.1, OpenSSL 4.1.0.

## The form of the URL a key file names

One source was read for the form of the URL a key file names: RFC 3986
(`rfc3986.txt` from rfc-editor.org, sha256 `3102dae4b68cebe4…`), at the lines for `authority`, `reg-name`,
`absolute-URI`, `pchar` and `query` only. The code does not parse by that grammar as a whole: it reads the host
off the string in the form A.3 gives, and allows after it the characters of `pchar`, `/` and, in the query, `?`.

## The wire names, and N9

Read for the names, not used by any code: the IANA "JSON Web Token Claims"
registry (fetched 2026-12-30, sha256 `0110cf6c8c8662af…`), the IANA media types and structured syntax suffix
registries (fetched 2026-12-30, `b4c9085b9e0542b9…`, `b787f47223a4206e…`), RFC 7515 at the lines on `typ`. Read
for N9, not used by any code: OpenID Signature Keys 1.0, draft 01, as served at
`https://openid.net/specs/openid-signature-keys-1_0.html` on 2026-12-30 (sha256 `93419f762fbcdab8…`).
