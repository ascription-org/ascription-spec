# Ascription: reference verifier and synthetic vectors

**DRAFT. No outside cryptographic review has been made. Not for production use. Names and rules may change.**
Do not rely on a verdict of this software for money, access or legal effect.

It holds a reference implementation of the check in section 4 of the Ascription attribution specification, version
3.7.0, a draft, with synthetic test vectors and a tool that checks them. The text is `SPEC.md`. The vector files name the specification by a `sha256_prefix`: that is the prefix of the
working text of version 3.7.0. `SPEC.md` is that text without its internal notes and history; every rule is the
same, but its own hash is different.

## Authors

Wanseob Lim (@wanseob), Simon Seojoon Kim (@seojoonkim).

## What it is, and is not

- A **reference**: written to be read against the specification line by line. It fails closed and has no fallback.
- **A draft, like the text.** Nobody outside has examined the specification or this code.
- The vectors are **synthetic**. Every key comes from a seed printed in the vector file. They show that this code
  agrees with itself and with the libraries it uses; they are **not known-answer tests** from an independent source.
- The wire names are those of version 3.7.0, for example `"ascription-act+jwt"`, `"signed_act"`, `"in_reply_to"`,
  `"ascription_domain"` and `"aauth-1.0-draft-00"` (`src/names.ts`, `WIRE_NAMES`). They are names of a draft and
  may change. The claim name `ascription` and the path `/.well-known/ascription.json` are the specification's own
  words. None of these names is registered anywhere.

## Open limits a caller must know

- **No limit on cached documents.** The document cache (`src/documents.ts`) keeps one entry per document it has
  fetched and never drops one for space. The documents are named by the senders of acts (the ascription domain and
  the provider), so a relying party whose policy accepts domains it does not know can be made to cache without
  bound. The specification does not yet say how many documents a relying party keeps, or what dropping one means
  for the rule of one fetch per minute. A caller that supplies a real network must bound the cache itself, and
  must not let a dropped entry be fetched again within the minute.
- **Nonces for acts only.** A required nonce must be one the relying party issued for acts (step 5). The store
  interface (`CommitStore`, `src/store.ts`) is given only the nonce's value and cannot tell what it was issued
  for. A caller that also issues nonces for other uses must keep those apart and answer "not live" for them.
- **Real key fetching stays off.** No code here resolves a name or opens a connection (see the table).

## Status

| Part | Status |
|---|---|
| Strict parsing (A.2), header checks (N5, N6), algorithm rows `Ed25519` and `ES256` (Appendix B) | implemented |
| Algorithm rows `ML-DSA-44`, `-65`, `-87` (Appendix B, "SHOULD support") | experimental: verified by the runtime's WebCrypto; fixtures signed by a second implementation |
| The check, steps 1-8, with provider keys and ascription pins held by the relying party | implemented |
| The signed `ascription` claim (N17), the provider's mark (N18), the ascription domain's file and the two kinds of pin (N19), policy on the ascription domain, the provider or the pair, names that are never fetched, one refresh per check for the document concerned | implemented; the file and the keys are fetched only through a network interface the caller supplies, and tested with a simulated one |
| Conversation and answer (N20) | the two claims are parsed and carried in the record as claimed. The presentation rule of N20 is the relying party's own, over its own records of acts: **not implemented**, and no helper is offered |
| Proof counting (section 5) through evaluators supplied by the relying party | implemented; exercised only with a test-only proof format. A format that names a key by a digest (N11) is not exercised: an evaluator has no way to report one |
| `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` | experimental, **off by default**, **outside conformance**. They are not rows of Appendix B: the specification lists them as pending registration and lets an implementation offer them as an experiment. The identifiers are those of draft-ietf-cose-sphincs-plus-12: **draft, pending registration**. Accepted only when the policy names them. |
| Stateful hash-based schemes (LMS/HSS, XMSS) | excluded by the specification; refused |
| Synthetic vectors, their generator and the check tool | implemented: 494 cases of the check, 195 addresses for the refused-address list, and 68 cases for reading a key set (47 key sets as text, 21 pinned lists) |
| Reading a fetched key set entry by entry (A.3) | implemented: an entry the strict reader refuses is not a key and does not fail the set; a pinned entry that cannot be read, or a pinned key of an Appendix B row with a badly encoded member, is refused when the pins are configured. How the set's outer object is read is still a reading of the reference's own |
| Provider key file (A.1) and the document cache (N7, N9: per document URL) | implemented over a network interface the caller supplies; tested with a simulated network only |
| Refused addresses for key fetching (N9) | implemented on a wide reading of the reference's own: every block of the IANA special-purpose registries, IPv4 multicast, and all IPv6 outside `2000::/3`; an IPv4-mapped address and a NAT64 well-known-prefix address are judged by the IPv4 address they carry. Not reviewed. |
| A real network adapter | pending, and **real key fetching stays off**. No code here resolves a name or opens a connection. |
| Hybrid acts (Appendix C) | unsupported: the specification defines no wire form |
| A shared, durable replay store | unsupported: the bundled store is in memory, one process |

Two things a user of this code must know:

- With no `accept` list in the policy, every pair of ascription domain and provider is accepted (the
  specification's default). With the fetching sources, that means any sender can make the verifier fetch from
  hosts the sender chose: the ascription domain's file, then the provider's key file and key set; the
  fetching rules of N9 are then the only guard, and N9 is provisional in the specification. The reference's list
  of refused addresses cannot know the relying party's own public addresses, or a
  translation prefix its network uses: a relying party adds those itself. An empty `accept` list accepts none.
- A replay store that fails or times out makes the act invalid, and the commit is not retried: the sender signs a
  new act.

Three more:

- A key source, a clock or a proof evaluator of the caller's own that throws does not make `verify()` throw. A
  failing key source or clock makes the act invalid; a proof on which an evaluator failed does not count.
- Users are counted by the `id` an evaluator reports, and by nothing else. A relying party that accepts more than
  one proof format must make sure that two formats never give one `id` to different users, for example with a
  label per format; the check cannot do that for it (step 8).
- Pinned keys are checked when they are given: `pinnedKeys()` throws a `PinnedKeysError` for an entry that cannot
  be read, and for a key of an Appendix B row with a member that is not the one base64url encoding of its bytes.

`COVERAGE.md` maps each rule of the specification to the vectors that exercise it, or says why a verifier cannot
check it, and marks the rows that are the reference's own reading where the specification is silent. `UPSTREAM.md` lists
every source and library by version, hash and licence.

## Running

Node 26 or later (the ML-DSA rows need a runtime whose WebCrypto has ML-DSA; SLH-DSA needs one whose OpenSSL has it). Dependencies install inside this directory:

```
npm ci --ignore-scripts
npm run gates                             # type check, tests, vectors
node tools/generate_vectors.ts --check    # the three vector files are reproduced byte for byte
node tools/check_vectors.ts               # the verifier gives the expected verdict on every case
```

The generator's `--write` mode is used only when the cases in `tools/cases.ts`, `tools/address_cases.ts` or
`tools/key_set_cases.ts` change.

Two more checks need files from outside the repository, so they are not part of the gates:

```
node tools/check_draft_examples.ts <path to draft-ietf-cose-sphincs-plus-12.txt>
node tools/check_address_registries.ts <directory with the four IANA registry files>
```

The first verifies the draft's own SLH-DSA examples with both implementations used here. The second compares the
refused-address list with the IANA registries it was written from. The registry files are not in this
repository; `UPSTREAM.md` names them.

## Reporting a problem

See `SECURITY.md`.

## Licence

Apache License 2.0; see `LICENSE`.
