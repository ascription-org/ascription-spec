# Ascription

**Version:** 3.7.0

**Authors:** Wanseob Lim (@wanseob), Simon Seojoon Kim (@seojoonkim)

*Autonomous agents. Accountable acts. Verifiable attribution.*

**DRAFT. Not reviewed by any outside cryptographer. Not for production use. Names and rules may change.**

**Unsubmitted pre-draft.** Not submitted to any standards body. No outside cryptographic review has been made.
A reference verifier with synthetic test cases exists and follows this version. Licence (intended): Apache-2.0
for spec and code; ERC text CC0. BCP 14 keywords. Keys, identifiers and domains in examples are synthetic. The
wire names are those of this draft; none is registered anywhere. Citations BY SOURCE unless marked: `L:n` AAuth
`aauth-protocol-1_0.md` @9a92f167 in `openid/aauth-protocol` ("the pin", A.1); `A:n` ARD `spec/ard.md` @26273d71
in `ards-project/ard-spec`; `K:n` AI Catalog `specification/ai-catalog.md` @579333fa in `Agent-Card/ai-catalog`;
AP2 `docs/ap2/` @e1ea56db (latest release NOT KNOWN); RFCs, IANA, NIST read 2026-12-20; RFC 3986 at the passages
N9 rests on. The reading that N9 names as a task was made on 2026-12-30 (OpenID Signature Keys 1.0, draft 01):
nothing in N9 had to change, and its word "provisional" stays until the next version of this text.

**Reading guide.** §0 is the idea; §1-§5, the `Nn` lines and Appendices A-B are normative; §6 lists limits; C-F are
informative, and F gives the reasons for the design. **Design principle:** the check, its encodings and its failure rule are strict, with no fallback;
algorithms, proof formats, transports, discovery and the protocols of each application domain stay open.

## 0. An act is a signed message (informative)

**Agents act autonomously, with accountability, through verifiable attribution.** Three pillars: **Autonomy** (the
agent acts on its own), **Act** (a signed message), **Accountability** (someone answers for each act), made possible
by **verifiable attribution** (who did it, and who stands behind it), the one thing this spec defines. "Verifiable"
means verified by the party receiving the act (§4), not proof to third parties later (§6). This spec defines no policy
and no law (liability is law's); it prepares the technical ground.

**An act is a signed message: from, to, content, time, plus who stands behind the sender.**

| Part | Field | Backed by, or rule |
|---|---|---|
| From | `iss`, the agent identifier | + the provider's word (vouches for the key and marks the agent, N18), + delegator proofs (lend authority) |
| In whose name | `ascription`, the ascription domain and the identity type | a claim until the provider's mark and that domain's own file both confirm it (N8, N17-N19) |
| To | `aud`, one string | the recipient agent, its origin, or a group (N16) |
| Content | the signed payload | + content bound to it by a SHA-256 inside it |
| Time | `iat` / `exp` | a short window |
| Message id | `jti` | a second copy is refused |
| Conversation, answer | `thread`, `in_reply_to`, both optional | the sender's claim; the recipient compares it with its own records (N20) |

The act travels in a **bundle** with the provider's word and any proofs; the recipient (the **relying party**)
checks it (§4) and keeps a local **record**. Attribution grants nothing; discovery, access and payment keep their own
protocols. A relying party may give the named parties latitude by its own policy, never on attribution alone: a
hijacked agent still signs valid acts.

**Where it applies** (informative, INFERENCE; no application implemented). Any domain in which an agent's message has effect:

- Requests and replies between agents; attribution goes both ways (§1).
- Group messages: one signed act to a group, checked by each member itself (N16).
- Published content, documents and code changes: the act carries a SHA-256 of the exact bytes (N2); this attributes
  the act that carries them, not their authorship, and readers downstream rely on the recipient's word (§6).
- Writes and bookings under a user's standing proof or per-act approval (§5).
- Reports and decisions the recipient keeps, so that it can check their signatures again later (N15).
- Tool calls: any transport may carry the bundle (§3); carriage over MCP is out of scope for this version (§6).
- Orders and payments: one application among many, with an example mapping in Appendix D.

## 1. Roles

One party may hold several roles; no field says whether it is a person, a business or software.

- **Agent.** Signs acts with its own key under its own identifier.
- **Provider** (in full: agent identity provider; AAuth: agent provider, L:232). Vouches for the agent's key and
  signs its token under its own domain (§3 From). This is the role every rule, the record and policy name, and the
  only one of the two a relying party checks. A self-hosted agent is its own provider (L:480);
  without a domain, the agent is anonymous, except as the next sentences say.
  A provider whose keys a relying party has pinned is named by what that relying party pinned. The name
  still has the form A.3 gives for the host of `iss`; it is a domain of that provider only where the relying party knows that the
  provider answers for it; otherwise it is a local label: those who saved the key recognise its holder by it, and no
  one else can check it. An ascription domain can be a local label in the same way, by an ascription pin (N19).
- **Operator.** The one who runs the agent. Often the provider, sometimes somebody else: a person may run an agent
  on an own computer while a service vouches for its key. Nothing in this spec checks or shows who runs an agent;
  the operator is never in the record and is never presented as attributed.
- **Ascription domain.** The domain in whose name the agent speaks. It is the provider's own domain or
  another: a firm whose agent runs on a rented platform speaks in the firm's name. Two statements stand behind it
  and nothing more: the provider's signed mark, *this agent may sign acts in the name of this domain* (N18), and the
  domain's own file, *this domain uses that provider* (N19). It has no key and signs nothing. It is not a user: no
  proof counts toward it, and it never counts as a user (§5).
- **User** (delegator). The person **or** business whose agent it is (a person's own agent, a business's service
  agent); lends authority inside a scope; published nowhere, known only through a proof the relying party accepts.
- **Relying party.** Any recipient of an act that has its own identifiers (§3 To): an agent, a service, a person's own
  agent, or each member of a group (N16); applies its own policy. Attribution is mutual: a service agent's replies pass
  the same check.

## 2. Three tiers

Each act gets one tier, read from the record (§4 step 8) only:

| Tier | When | Attributed to |
|---|---|---|
| User and provider | valid act, at least one proof counted (§5) | each counted user, and the provider |
| Provider alone | valid act, no proof counted | the provider |
| Anonymous | no bundle, or §4 failed | no one; there is no record |

A proof that does not count is not reported; one the act lists but the bundle lacks fails the act (step 6).

- **N1.** An anonymous act yields no record; a relying party MAY serve it as unattributed (scripted flows, or a
  refusal). It MUST NOT present a self-asserted name (card `provider.organization`, provider metadata `name`, catalog
  `displayName`, a TLS host) or any name in an invalid bundle as attributed; only the record's `agent`, `provider` and
  `delegators` are. Only the record's `ascription` MAY be presented as the domain in whose name the agent speaks:
  named, not attributed; never as having signed, sent or approved the act; and, where it differs from `provider`,
  only together with the provider.
- **N2.** Only the signed payload, and content bound to it by a SHA-256 inside it, is attributed; a relying party MUST
  NOT present anything else that travels with the act as attributed.

## 3. The message

**From.** `iss` is the agent identifier, in the syntax of the act's **identity type** (A.5). The signed claim
`ascription` names the ascription domain and that type (N17). The type supplies the **provider's word**: a statement
signed by a provider key, *agent X with key K is ours until T and may sign acts in the name of domain A* (N18),
verified with keys the relying party pinned for that provider and type or reached from the type's fixed path
under the provider's domain, after the ascription domain's file, or an ascription pin, names that provider with the
type (N19). An agent writes into `ascription.domain` the string that the mark of its current token holds, and into
`type` that token's type. One type is specified: AAuth, where the identifier is
`aauth:<local>@<provider host>`, the word is the AAuth agent token, K is its `cnf.jwk` and the key file is
`https://<host>/.well-known/aauth-agent.json`. Detail: Appendix A.

- **N3.** The part of an agent identifier that the provider assigns (AAuth: the `local` part) MUST NOT contain or
  derive from a user identifier; AAuth: it MUST also carry at least 128 random bits. The provider's domain in the
  identifier is not a user identifier in the sense of N3 and N4, also where the provider is a person (a
  self-hosted agent, or a name a hosting service lends: §6). One person may be the provider and the ascription
  domain of several agents; all of them then carry that one domain.
- **N4.** A provider's word carried with acts or listed MUST identify no user; its issuer names the provider
  and is not such a claim (N3). AAuth: the agent token has no
  `ps`, or one shared by all users of its provider, and no other claim identifying a user; its lifetime SHOULD NOT
  exceed 24 hours (L:556). N4 binds the provider, not the verifier.
  Of the claims that could identify a user, the mark (N18) is the one exception: it names the ascription domain, at the request of that domain's
  holder, who proved control of it to the provider, a firm and a person alike. Where the domain is a person's own,
  it then stands in every act, token and record. The rule holds for everything else in the token.
- **N17.** The act's payload MUST contain `ascription`: a JSON object with exactly the two members `domain` and
  `type`, both strings. `domain` is the ascription domain, in the form A.3 gives for the host of a provider (lowercase A-labels, two or more
  labels, no port, no path). `type` is one type name of A.5. An act without the claim, with another value, or with a
  type the relying party does not implement or accept is invalid; no other type is tried and nothing is guessed.
- **N18.** The provider's word MUST carry the mark `ascription_domain`, the provider's yes for this agent to sign acts in
  the name of the ascription domain; an act whose word has no mark is invalid. The mark is a string that byte-equals
  the act's `ascription.domain`; any other value is invalid. The provider's domain is read from
  the word (AAuth: the host of `iss`); it equals the ascription domain or not. A provider MUST write the mark by its
  own decision for that agent, and only at the request of the party that proved to it control of the ascription
  domain, a firm and a person alike: never
  because that domain's file names the provider, and never from a value an agent or a tenant supplies. It MUST NOT
  mark one agent identifier for two ascription domains, at the same time or one after the other: another domain is
  another agent identifier. It MUST stop marking for a domain when the party that proved control ends the
  arrangement, or when it learns that this party no longer controls the domain. These duties bind the provider, not the verifier; no relying party can check whether
  they were kept (§6).
- **N19.** An ascription domain publishes `https://<domain>/.well-known/ascription.json`: a JSON object (A.2's rules
  for JSON as for a payload; a breach of them anywhere in the file makes the whole file unusable, and unlike a key
  set, A.3, no entry is judged alone) with `domain`, a string that MUST byte-equal the domain it was fetched for,
  and `types`, an array. Each
  entry MUST be written as an object with a string `type`, optionally `provider`, a string in the form A.3 gives
  for the host of `iss`, and only the further members that type defines, none of which is a path, a URL or a key. An entry
  without `provider` names the domain itself as provider. Entries are alternatives: any one that matches suffices. A relying party ignores every member it does not know, at
  the top level and in an entry, and skips an entry that is not an object, has no string `type`, names a type it
  does not know, or has a `provider` that is not a string of that form; such a `provider` is never read as absent.
  The act is valid only if at least one entry that is not skipped has a `type` that byte-equals `ascription.type`
  and names a provider that byte-equals the provider's domain of the word, compared as whole strings; an empty
  array accepts none. A relying party that has no usable copy of the file within the maximum age (N7), because it
  is missing, unreachable, over the relying party's size bound, or not a JSON object with that `domain` and an
  array `types`, treats the act as invalid: there is no default type, and no fall back to the provider alone.
  The file names providers, never single agents: the provider's mark is the only statement about one
  agent (§6). A later companion may define further members of the file, for instance an informative list of
  time-stamping services; a relying party ignores what it does not know, so none can restrict or widen this rule.
  Pins are of two kinds and independent. A relying party that holds an **ascription pin** (*this domain uses that
  provider with this type*) reads no file for that domain and accepts for it only the pairs of provider and type
  that it pinned; an act that names the domain with another provider or type is invalid. One that pinned **keys**
  for a provider and type does not fetch that provider's key file (N9). With only keys pinned, the file is still
  read; with only the ascription pin, the keys are still fetched. A name that is never fetched needs a pin for each
  role it holds: an ascription pin as ascription domain, pinned keys as provider; a local label that is both (§1)
  needs both. A pin is the relying party's own record
  and the mark is still required. A pin that is refused when it is given (A.2, A.3; an ascription pin whose domain
  or provider has not the form A.3 gives for a host) is a configuration error: no check is run with it. An ascription pin is the one route on which the type is not read from the file; without it, a name that exists only by pin could not be accepted.
  A relying party MUST NOT fetch from a host whose last label is `invalid`, `test` or `localhost`,
  whether it is the ascription domain, the provider's domain or a host that a key file names: an act for which such a
  fetch would be needed is invalid, so such a name is usable only where the pin that replaces that fetch is held.
  For the ascription domain and the provider's domain this test is offline (N7); for a host that a key file names
  it is made when that file is read.

**To.** `aud` is one string. A recipient's **own identifiers**: its agent identifier; its origin, if it alone answers
for it; each group identifier it is a member of (N16). A sender MUST set `aud` to the `iss` of the recipient's last
verified act to it; else the origin it contacts; else the identifier it was given, a claim until the recipient's first
verified act; to a group, the group's identifier.

- **N16.** One act, one signature, MAY go to a group: `aud` is the identifier the group's host issued for it, which
  MUST be under that host's own origin and have this form: `https://`, then a host in the form A.3 gives for `iss`,
  then a path that begins with `/` and has one or more further characters, all from `A-Za-z0-9-._~/`, with no segment
  equal to `.` or `..`; no port, user information, query or fragment. So it differs from every origin and every
  `aauth:` identifier. It is compared as a string and is never parsed as a URL or normalised; a member counts no other
  form as a group identifier. A member counts it among its own
  identifiers only while its own state, on the host's word, makes it a member (learned outside this spec, never by
  fetching an address taken from `aud`); a member sets its own bound on the age of its membership state. Each member
  runs §4 itself and deduplicates separately (step 7). The act fails `aud` in a group with another identifier, so it
  cannot be forwarded there (§6). A sender MAY instead send one act per member.

**Content.** The JWS payload: these claims, application claims, and optionally `proof_digests` (§5) and
`nonce` (a string: a fresh nonce a relying party MAY require). Other content counts only by a SHA-256 inside it.
The claim names of this specification are its own: an application's data under one of them belongs inside the
application's own object, since a value of another form at the top level of the payload can make the act invalid
(A.2). The mark `ascription_domain` counts only in the provider's word (N18); a claim of that name in an act is an
application claim and is not read.

- **N20.** An act MAY say which conversation it belongs to and which act it answers: `thread` is the
  `act_digest` (step 8) of the act that started the conversation, and the first act carries none; `in_reply_to` is
  the `act_digest` of the one act this act answers. Neither is ever required; a well-formed claim (A.2) never changes
  the verdict or the tier. Both are the sender's claims. A relying party MUST NOT present an act as an answer unless
  `in_reply_to` equals the `act_digest` of an act D that it sent or accepted, nor as part of a conversation unless
  `thread` equals the `act_digest` of an act R that it sent or accepted and that carries no `thread`
  itself; and in either case only if, by its own records, the act's sender (the `agent`, `provider` and `type` of the
  record) sent the act named or was addressed by it, alone or as a member of the group it was addressed to; for a
  conversation it is enough that the sender sent, or was addressed by, any act the relying party already presents as
  part of it. Where the act named was addressed to an origin and not to an agent, whether the sender "was addressed by
  it" is for the relying party's own records of where it sent that act; this spec gives no test (§6). Where both
  claims are
  present, it MUST NOT present the act as an answer within that conversation unless D is R, or D's own
  `thread` equals the act's.

**Time and id:** `iat`, `exp` and `jti` are required (RFC 7519 §4.1); `jti` is a string of 1 to 128 UTF-8 bytes.
`iat` and `exp` are JSON numbers (RFC 7519 NumericDate), in the range A.2 sets. A sender SHOULD write
integers.

**Signature and carriage.** A compact JWS (RFC 7515 §7.1) by the agent key; header `alg`, `typ` = `ascription-act+jwt`. Any
transport carries the bundle `{"signed_act": …, "agent_token": …, "proofs": [ "…" ]}`.

- **N5.** Algorithm-agile: an act's `alg` MUST be an Appendix B row, narrowed by policy, and pass its checks; any
  other (`none`, `EdDSA`, symmetric: L:2254-2257; stateful hash-based) is rejected. Implementations MUST support
  Ed25519 (AAuth's mandatory algorithm, L:2250) and SHOULD support ES256, for compatibility. Post-quantum algorithms
  are RECOMMENDED: implementations SHOULD support RFC 9964's ML-DSA, and a relying party MAY require one for the act,
  the agent token or both; only both resist a quantum forger (§6). SLH-DSA (FIPS 205) is the intended recommended
  post-quantum algorithm, pending registration: a point release of this spec, made after its JOSE identifiers are
  registered, adds it to Appendix B. An act with a classical and a post-quantum
  signature waits for its wire form (Appendix C, PENDING).
  Informative: a post-quantum act with a post-quantum token is several kilobytes (ML-DSA-44: 2420-byte signature,
  1312-byte key, RFC 9964 lines 197-205, BY SOURCE; two signatures and a key are about 8 KB in base64url,
  INFERENCE), which matters for transports that cap message or header size.
  An SLH-DSA signature under either pending name (Appendix B) is 7856 bytes (draft-ietf-cose-sphincs-plus-12, BY
  SOURCE); an act and token both signed so are over 20 KB in base64url (INFERENCE: 2 × 7856 bytes × 4/3).
  SLH-DSA signing takes from tens of milliseconds to over a second per act, by parameter set and implementation;
  verification is fast (MEASURED on synthetic seeds, one arm64 machine, one act-sized message). Through
  OpenSSL 4.1.0 (median): signing 66 ms for `SLH-DSA-SHA2-128s` and 315 ms for `SLH-DSA-SHAKE-128s`, verification
  under 1 ms. In pure JavaScript (`@noble/post-quantum` 0.8.0, one run): signing 312 ms and 1121 ms, verification
  about 1 ms. Ed25519 and ML-DSA-44 were timed in pure JavaScript only (median): they sign in under 1 ms. These
  figures do not cover other hardware, key generation or signing under load.
- **N6.** The act's protected header MUST NOT contain `jwk`, `jku`, `kid`, `x5u` or `x5c`; the only act key is the key
  in the provider's word (AAuth: the token's `cnf.jwk`). A compact JWS under the act key with `typ` `ascription-act+jwt` is
  an act; the key MUST NOT sign anything else with that `typ`, and MUST NOT be used through an interface that signs
  bytes or a digest chosen by another party. No relying party can check this (§6).

## 4. Verification

Input: the bundle, the relying party's own identifiers (§3; never an origin it does not alone answer for, such as
that of a platform that runs other agents) and policy. Output: **invalid**, or **valid** with a record.

1. **Parse** per A.2.
2. **Identity check**, by the act's type alone (N17): the provider's word is the bundle's only, never one from a card
   or catalog; it is of that type by its own signed tag (AAuth: `typ` and `dwk`); it carries the mark (N18); the
   ascription domain's file names the provider with the type or, where an ascription pin is held for that domain, the
   pin does (N19); and it verifies
   per its type (AAuth: A.3) with keys from that type's key file under the provider's domain (N9) or pinned keys
   only. The check gives the agent identifier, the act key, the provider's domain, the ascription domain, the
   word's end and the type.
3. **Bind.** The act's `iss` equals the agent identifier of the word exactly. AAuth: that is the token's `sub`
   (L:543). Split `sub` at its last `@`: the part before
   is exactly `aauth:` followed by 1 to 255 characters of `A-Za-z0-9-_+.` (the pin's `local`, L:527, BY
   SOURCE), anything else invalid; the part after byte-equals the host of the token's `iss`, lowercase ASCII
   A-labels: that is the provider's domain, which need not be `ascription.domain`.
4. **Act signature** verifies under the act key (AAuth: `cnf.jwk`); the act's `alg` equals that key's `alg`; that
   row's checks pass.
5. **Audience and freshness.** `aud` is a single string equal to one of its own identifiers (an array is invalid);
   `iat` ≤ now + skew; now < `exp`; `iat` < `exp`; `exp - iat` within policy; `jti` 1-128 bytes; a required
   `nonce` is a string, a nonce it issued for acts and has not consumed. The act's times are not compared with the token's. An
   act's `nbf`, if any, is an application claim and is not checked.
6. **Listed proofs present.** Every `proof_digests` digest matches a proof in the bundle.
7. **Commit**, one atomic step in one store shared by every instance accepting for the same recipient: check-and-set
   the replay key (recipient identifier, provider's domain, type, `iss`, `jti`), kept until `exp` plus skew, and consume the required nonce; a
   key present or a nonce consumed is invalid. The recipient identifier is the relying party's agent identifier, or
   its origin if it has none; never a group identifier.
8. **Record.** Count each proof per §5 (one that does not count is skipped). Output
   `{act_digest, agent, provider, ascription, type, delegators: [{id, basis}], verified_at}`, with `thread` and `in_reply_to` when
   the act carries them (N20; as claimed, never as checked): `act_digest` is base64url SHA-256 of the
   act's JWS signing input, `header.payload` as received (hybrid: C); `agent` the act's `iss`, which names an agent
   only together with `provider`; `provider` the provider's domain that step 2 gave, the bare domain for every type, never
   normalised, which rests on the provider's signature; `ascription` the act's `ascription.domain`, which rests on
   the mark and on a file its web host served to the relying party within the maximum cache age (N7), or on a pin; `type` the act's `ascription.type`; one `delegators` entry per counted user, `id` the identifier the
   proof's format gives the user, qualified by its issuer where that format scopes it (e.g. AAuth `(ps, sub)`,
   L:3061), opaque (`id` is a non-empty string, and a proof whose format gives an empty one does not count; where a
   format scopes it, the issuer and the identifier are joined so that no two distinct pairs give the same string; two
   ids are the same user only if byte-equal; a relying party that accepts more than one proof format MUST ensure that
   two formats never give the same `id` for different users, for example by prefixing each `id` with a label of its
   own for the format and a separator that no label contains), and
   `basis` an array of `"standing"`, `"approval"` or both; `verified_at` the time of the check, in seconds since the
   epoch (informative: read the clock once per check). The record is local, not a wire object; only it grants a tier.

Defaults where policy sets none: skew 60 s (L:2409), token `exp - iat` 24 h, act `exp - iat` 5 minutes, and
the bounds of A.2: a bundle of 262144 bytes, 32 proofs, and 32 levels of nesting: the outermost value of the bundle, of
a header or of a payload is level 0, and a value at a level above 32 makes the bundle invalid. Each fetched document
(the file of N19, a key file, a key set) has the same default bound of 262144 bytes; one over the bound is unusable
(N9, N19).
With no policy, every pair of ascription domain and provider is accepted, so any bundle causes fetches from
the hosts it names (the ascription domain's file, then the provider's key file and its key set: N9);
the record names the provider and the ascription domain and grants nothing (§0). A policy that is a list of accepted
ascription domains, providers or pairs and is empty accepts none; it is not the same as no policy. Policy names an
ascription domain, a provider, an identity type, or any of these together, by exact string; whatever an entry
leaves out is unrestricted, so an entry that names nothing accepts every pair. A relying party MAY accept only some types, for all, for
one ascription domain or for one provider. A provider and type pinned with an empty list of keys has no keys: an
act whose word names them is invalid before any fetch (N7).

- **N7.** A relying party MUST run steps 1-8: the offline checks (step 1, both `exp`, the act's `aud`, step 6, N17, the
  word's type tag and mark (N18), the form of the word's issuer (AAuth: `iss`, A.3), step 3, the last-label test of
  N19 on both domains, policy and pins on the ascription domain, the provider and the type) before
  any fetch; these read the word as received, before it verifies, and nothing read so is relied on unless step 2
  then passes; the ascription domain's file is fetched before the provider's key file, and the key file only once N19 is met for
  the act, by a matching entry of that file or by an ascription pin; step 7 only after every check in 1-6 has passed; step 8 last. Any failure
  in 1-7 is invalid; nothing is written to the replay or nonce store before step 7. The one retry per check, one in all and not one per
  document, is a single
  refresh of the document its trigger concerns: the file of N19 for a type or provider that a cached copy does not
  name; the key file and then its key set for a `kid` miss or a signature failure under a cached key. Where the
  refresh of the key file is refused or fails, the key set is still refreshed, at the `jwks_uri` of the key file in
  hand. A document is a kind (the file of N19, a key file, a key set) at a URL, and every count below is per
  document: one URL read as two kinds is two documents. Whether a fetched document has the required form depends
  on its kind and its URL alone; a later identity type whose key file or key set is read differently makes those
  documents kinds of their own. A document is
  fetched at most once per minute, counted from its last fetch attempt, the first fetch included (AAuth's floor,
  L:2373-2375): a first fetch is never refused by this, and a refresh is refused while the copy in hand was fetched
  less than a minute ago. Fetching again a cached copy that is past its maximum age is an ordinary fetch, not the
  retry. Never another token, key, identifier, type or scheme. It MUST NOT use a cached file of N19, key file or
  key set older than its maximum cache age (default 24 h, the same for all three, whatever the response's cache
  headers say), counted from its own last successful
  fetch, even when a fetch fails
  (AAuth: SHOULD, L:2373); pins of either kind are outside this rule. A failed fetch or refresh leaves every cached document
  of the chain usable until its own maximum age; a refresh replaces a cached document only by one that was fetched
  and has the required form, and a file so fetched takes effect at once, whatever it no longer names.
- **N8.** A relying party MUST NOT take the agent key or the provider from anywhere else (a card or its `provider`, a
  catalog entry or manifest, provider metadata, the serving host, a TLS session, `agentWallet`, `agentSigner`); policy
  matches the provider and the ascription domain by exact string. `ascription` and the file of N19 are pointers: neither gives a key. The
  provider is read only from the word, and counts only once the word has verified under keys pinned for it or
  reached from its domain. The ascription domain is taken only from the signed claim, and is named only once the
  mark confirms it and either that domain's file or an ascription pin does: never from a card, a catalog, the serving
  host or the agent identifier.
- **N9** (provisional; task before publishing: read OpenID Signature Keys, which AAuth requires with "egress
  admission" and which may replace or conflict with this rule, then keep or replace N9; L:2377, L:2405). Fetches of
  the file of N19, the key file and its `jwks_uri` (`https` only) MUST send no credentials, follow no redirects, bound size and time,
  resolve the host once and connect to that address, refuse private, loopback and link-local addresses, and cache a
  failure per document (N7: a kind at a URL) for at least a minute, a failure being any fetch that gave no document of the required
  form (any response but a 200 with a body included); a cached copy stays usable as N7 says; a relying party that pins keys for a
  provider and type MUST use only those and fetch no key file or key set for it, and one that holds an ascription
  pin fetches no file of N19 for that domain. The first URLs (the file of N19 at the ascription domain, the type's key file
  at the provider's domain) are built by the relying party from those domains and fixed paths; the one further URL is
  the one the type's key file names where its pinned text defines it (AAuth: `jwks_uri`): `https://`, then a host in the form A.3 gives for `iss`, then nothing or a path that begins
  with `/`, then an optional query, and no fragment, the path and the query made only of the characters RFC 3986
  allows there. So the host has no port, no user information, no uppercase letter, no percent-encoded character
  and no trailing dot; it is read off the string, never through a URL parser, and the last-label test of N19 is
  made on it as written; any other value makes the key file unusable. No URL is ever taken from
  the act, the bundle or the file of N19, and none is fetched from a host that N19 excludes.
  Informative: N9 stays provisional until the
  OpenID Signature Keys task. The reference's list of refused addresses (widened 2026-12-20) goes beyond the
  three classes named above: it refuses every block of the IANA special-purpose address registries, multicast and
  reserved space, and all IPv6 space outside `2000::/3`, except that a NAT64 `64:ff9b::/96` or IPv4-mapped address is
  judged by the IPv4 address it carries.
  The list is a copy made on that date, has had no outside review, and cannot know a network's own translation prefix
  or a relying party's own public addresses. The reference has no network adapter, and real key fetching stays off
  (BY SOURCE).

## 5. Delegation

No format of ours. `proofs` holds strings in formats the relying party already verifies (a credential, a
sender-constrained access token, a payment mandate); a proof's digest is the base64url SHA-256 of its UTF-8 bytes. A
**standing** proof grants authority in advance; an **approval** is the user's yes to one act, through a channel the
relying party trusts, possibly automated.

- **N10.** A relying party MUST count a proof toward a user only if it verifies under its format's rules with a key
  the relying party binds to that user by its own means; names this agent's act key or identifier (by identifier only
  if the identifier holds the provider's domain, as AAuth's does, or the proof names the provider's domain, the type and
  the identifier); is in date (its
  start, if it has one, ≤ now + skew, and now < its end, with the clock reading and skew of step 5; a proof with no end is not in date); covers
  this act as the relying party reads its scope; and is tied to it: a standing proof by its digest in the signed
  `proof_digests`, so no relay can swap in another user's proof; an approval by naming the act's `act_digest`
  (N12), and only for a user whom the relying party's own state ties to this act. Each user counts once. A relying
  party with no state about the user cannot count an approval (the act is then the provider's alone); a later version
  may add a way.
- **N11.** A signed act, agent token or record is never a proof; a proof signed by the act key never counts; a proof
  any holder could present (a bearer credential) never counts, and an agent MUST NOT send one.
  A credential issued for access to a resource (an access token, AAuth's auth token included) never counts by
  naming the act key: it is the user's yes to requests, not to acts. It counts only if it also names the agent
  identifier (N10) and the relying party reads its scope as covering acts. Every proof is
  disclosed to the relying party, any relay and, for a group act, every member.
  To tell whether a proof is signed by the act key, keys are compared as decoded public key bytes with their parameter
  set (Ed25519: the 32 bytes of `x`; ES256: `x` and `y`; ML-DSA: `alg` and `pub`), never as JWK text. A proof key that
  names another key type than the act key, or the same type and another parameter set (`crv`; for `AKP`, `alg`),
  differs from it. A proof key of the act key's type and parameter set that cannot be decoded is not shown to differ,
  and the proof does not count.
  A key given as a JWK cannot be decoded if a member that the list above names for it (`x`, `y` or `pub`) is absent, is
  not a string, is not a base64url value (A.2), or does not have the length its parameter set requires. A proof key that gives no key type, or
  that is of the act key's type and gives no parameter set, is not shown to differ either, and the proof does not count.
  A key that a proof names (N10) is compared with the act key as decoded public key bytes with their parameter set,
  as above. A named key that cannot be decoded names no key; the proof can then count only by naming the agent
  identifier. Where a format names a key by a digest of it, the digest is computed over the act key by the format's rules
  and compared, and that is not a key that cannot be decoded; but it names a key only if it is a cryptographic hash with
  at least 256 bits of output over the key's type, its parameter set and its public key bytes (the RFC 7638
  thumbprint with SHA-256 is one). A key identifier, a label, or a shorter or truncated digest names no key.
- **N12.** An approval MUST be bound to one act; carried as a proof, it names that act's `act_digest`.
- **N13.** A relying party MUST NOT report a signature, proof or approval as evidence of human presence, consent or
  intent.
- **N14.** An agent token, catalog entry or card MUST NOT carry a delegation proof or identify any user but its own
  publisher (the mark aside, N4); advertised acceptance policy ("writes to shared records need approval") is allowed and advisory.

Informative: a relying party may hold a verified act until its approval arrives. A sub-agent is an agent like any
other. An AAuth auth token "carries no agent identifier" (L:1861), so it never counts (N11), although its `cnf`
key is now the act key.

## 6. Security, privacy, limits

**Dependency rule.** The core depends on nothing hosted by us or a third party (but see the key-file limit
below); each party's own file at its own domain is allowed (the ascription domain's file of N19, the provider's key file), or
pins. A namespace domain is an identifier
prefix only: never fetched, never a trust root. No wire name of this version stands under a namespace domain: the two labels of
Appendix E, `ascription-trust` and `ascription-agent-token`, are plain strings, compared as strings, and name
nothing to fetch.

- **N15.** A relying party that may need the attribution later SHOULD keep the bundle bytes, the provider key used
  (`kid` and JWK), the file of N19 used or the ascription pin used in its place, and the record, weighing retention against privacy (L:3041-3051).

**Disclosed limits** (INFERENCE unless cited).

- Attribution holds at receipt. With the stored bundle, key and record (N15) the relying party can check the
  signatures again after a rotation, and the time checks as of `verified_at`; that is not a second run of §4, whose
  replay or expiry check would fail. No third party can know that the stored key was the provider's. Hijacked,
  injected or induced acts are attributed like any other.
- The provider is a domain, not a legal entity (L:2065): a business is provider only under its own domain; on a
  platform it is the ascription domain, if its own file names the platform and the platform marks the agent, or a
  user through its own proof. The ascription domain is likewise a domain, not a person or a legal entity. A pinned
  name may be only a local label (§1); if it is also a real
  domain name, the holder of that domain can use it toward relying parties without the pin, and a relying party that
  pinned keys under such a name without an ascription pin lets those keys' holder speak in the real domain's name
  whenever that domain's own file names itself. A lapsed or transferred domain moves future attribution (pinning narrows
  this). Where the provider also runs the user's account or issues the proof (L:481), the user's attribution rests on
  its word.
- The key-file route rests on DNS and on the web's certificate authorities, like any HTTPS fetch: whoever can answer
  for the provider's host (L:2065), or for the host its `jwks_uri` names, with a certificate the relying party accepts
  can serve false keys, and so mint agents of that provider. Pinned keys avoid this, if the pins were obtained
  safely.
- A provider is named by a domain name (A.3): one at a bare IP address or a one-label host such as `localhost` is
  refused, whether or not the pin's grammar admits it.
- A provider key, fetched or pinned, that carries a member `d` or `priv` is refused when a token selects it (A.3),
  which is stricter than the pin. This catches only what the selected key itself shows: a private part that leaked
  another way, or was published once and then removed, is not seen.
- A token whose `aud` does not name the relying party is refused (A.3), which is stricter than the pin: the pin lets a
  provider add claims to its token (L:565).
- A stolen agent key signs until `exp`; a stolen provider key mints agents. Withdrawal is `exp` and key removal, within
  the cache age (N7); a relying party that pinned a provider's keys never sees a key's removal, and one that holds an
  ascription pin never sees a type or a provider leaving the domain's file (a key pin alone still reads it); a directly accepted token has no
  revocation path (L:2799). Anyone can spend a document's one refresh per
  minute: the domain's file by naming a type or provider it does not hold, a provider's keys by a false `kid`; so
  a token under a just-rotated key, or an act under a just-added provider, may fail, closed, for a minute. Providers
  whose key files name the same key set share its refresh. A standing proof lasts until it expires
  or its format revokes it.
- Agent key, provider domain and ascription domain correlate a user across services (L:3063-3065); one agent per
  service avoids the first, not the last: a person's own ascription domain is in every act, token and record, on a
  platform as under self-hosting, and every AAuth resource the agent calls sees it in the token (N4). Where one
  person is the provider or the ascription domain of several agents, everyone any of them writes to can see by the
  domain that they belong together.
- A reassigned agent identifier makes old records name a new agent; an unexpired standing proof naming only the
  identifier counts for it (one naming the act key does not), and until `exp` it accepts acts addressed to the old one.
- A group act is addressed to the group, not a member; the record omits `aud` (read it in the payload). Membership
  is the host's word: any member it lists, late joiners included, accepts before `exp`; any member or the host can
  pass the act to a member the sender's copy never reached; a group identifier reused inside one host admits it in
  another group there. An act carries at most one `nonce`, so of the members that require a nonce, only the
  one that issued it can accept the act.
- No channel or request binding: whoever presents a captured bundle first gets the response; the nonce narrows this.
  Attribution is per hop; past the first, a user appears only through a proof naming that hop's agent.
  A reply is attributed to the replying agent and its provider, not to the origin the sender contacted; where the two
  differ, only the channel links them. The reply's record also names its ascription domain; where that is the host
  contacted, the name matches and nothing more is shown. N20 has no test for whether an agent "was addressed by" an
  act sent to an origin.
- N6 is uncheckable: the act key is also the agent's AAuth request key (L:261, L:2284), so one stolen key gives access
  and acts. A request signature cannot verify as an act: an RFC 9421 signature base ends with a
  `"@signature-params"` line, and a JWS signing input holds only base64url characters and one dot (INFERENCE; of
  RFC 9421 only that passage was read). The pin names one more scheme, `jkt-jwt`, for the provider's key-refresh
  ceremony (L:2280), defined in a document that was not read: whether the agent key signs there, and what, is NOT
  KNOWN, so A.6 item 9 is not yet shown for AAuth in full.
- The mark limits who may sign acts, not where the token works: a marked token is an ordinary AAuth agent token, and
  the pin sends a resource to RFC 7519, under which a claim that is not understood is ignored (L:565, L:2402; RFC
  7519 §4; NOT MEASURED on any implementation). A provider whose tokens are issued by software or a service it does not run depends
  on it writing the mark only for the agents and domains the provider decided, and never copying a requested claim
  into the token (N18).
- The ascription domain's file names a provider, not an agent, so the domain trusts that provider
  completely: for every agent it marks with the domain's name. A mark for a domain whose file does not name the
  provider gives invalid acts, so a provider cannot speak for a domain that never chose it. Among the domains that
  did choose it, only the provider's duty (N18) keeps one customer's agents out of another's name, and no relying
  party can check whether that duty was kept: a provider that marks the wrong customer's agent for a domain, by
  error or on purpose, is not noticed by any relying party. How control of a domain is proved to the provider is the
  provider's own method. The same reach goes to whoever steals that provider's key or serves false keys for its
  host: they can mark agents for every domain whose file names it, until the domain drops the provider, which takes
  effect within the cache age (N7) and never for a holder of an ascription pin.
- A proof names the agent, never the ascription domain (N10). If a provider marks one agent identifier for a second
  domain, against N18, an unexpired standing proof counts there too, and N20 matches a sender without the ascription
  domain; each act is presented under its own record's `ascription`.
- One service as provider and ascription domain for many people, each of whom runs an agent on an own computer
  while the service signs its token. Such an act shows the service's name, not the person's. Two people are told
  apart by the agent identifier only, a random string (N3). The service can speak as any of them: it signs the
  tokens, so it can issue one for a key of its own under any of their identifiers, and pinning the service's keys
  does not help, because the service's own key made the token. A relying party may, by its own policy, accept an
  agent only under a key it saved; the service then cannot replace that agent toward it, but each rotation of the
  agent's key (normal under AAuth, L:545) stops that agent's acts there until the relying party saves the new key
  by its own means, and this spec defines no way to announce a new key.
- The two names in a record differ in strength. The provider rests on a signature that travels with the act. The
  ascription domain rests on that signature's mark and on a file its web host served to the relying party within the
  maximum cache age (N7): the file can
  differ per reader, and a kept copy (N15) proves nothing to anyone else. The domain has no key and signed nothing.
  Its acts are invalid while its file is unreachable for a relying party with nothing cached.
- After a change. When a domain drops a provider from its file, that provider's marked tokens still pass until the
  relying party's copy ages out, and a relying party with an ascription pin never sees it. When a provider stops
  marking for a domain, tokens already issued pass until their end. When a domain moves to another provider, every
  agent identifier changes, because it holds the provider's host: standing proofs that name the identifier stop
  counting, and records name new agents. A lapsed or sold domain lets its new holder name any provider.
- A name lent by a hosting service. A person without a domain may run the agent and sign its tokens on an own
  computer while a service publishes that person's public provider key and file under a name on the service's
  host. That service can publish another key or name another provider, and so speak in the person's name toward
  every relying party that holds no pin; so can whoever controls the service's domain, its DNS or a certificate for
  that host, and whoever is given the name later. Only pins protect, and they reach only those who hold them.
- The file of N19 is hosted and unsigned: whoever can write that file can add a type or name a provider of their
  own, and so speak in the domain's name with their own keys; it is as critical as a key file. Whoever breaks the weakest
  type an ascription domain lists speaks in that domain's name. So A.6 admits no type weaker than the key-file route, and a relying
  party may accept fewer types. A withdrawn type still passes for up to the cache age (N7). The file can differ per
  reader and per moment, so one group act can be valid for some members only; the only signed yes is the mark.
- With no policy on ascription domains, any sender can make a relying party fetch the fixed path of N19 at any host
  it names.
- A key file may name any URL as its key set, another party's ascription file included. Counted per URL alone, the
  failed read of that URL as a key set would be remembered against the file itself, and its refresh spent: the
  other party's acts would be refused for a minute, at will. So a document is a kind at a URL (N7).
- A key file, or the outer object of a key set, that breaks A.2's rules for JSON (a duplicate member name, a byte
  order mark, an unpaired surrogate, a number that converts to infinity) is unusable, which is stricter than the
  pin; every token of that provider is then invalid until the document is corrected.
- The form N9 gives the URL of a key set is stricter than the pin, which asks only for `https` (L:2055): a key set
  at a port, on a host with an uppercase letter, at an IP address or on a one-label host is refused, although
  AAuth allows it.
- A key file names its key set by a URL (`jwks_uri`) that may be on another host: with no policy, anyone
  with a domain can make a relying party send one request to a host and path of the sender's choosing.
  Requiring that host to be the provider's own would be stricter than the pin and is not proposed.
- Each fetch tells the host asked (the ascription domain, the provider) that a relying party is reading a message, and when; a sender that uses one
  host name per recipient learns who. This holds for the key file as for the file of N19. An ascription pin, or a policy that names
  ascription domains or pairs, means no fetch from an unknown host; pinned keys or a policy on providers alone do
  not: the file of the named ascription domain is still fetched. A cold cache costs three requests for AAuth, on up to three hosts.
- A conversation or an answer (N20) is the sender's claim. A digest shows nothing about validity: an input with a bad
  signature has the same one. A relying party without its own record of the act named sees a claim only; so does a
  member that joined a group later. Where a sender sends one act per member, each copy has its own digest. A
  conversation's digest links its acts for anyone who sees them. Not shown: that the sender read the act it answers,
  that this is the only answer, or any order. `act_digest` leaves out the signature.
- A type name carries the version of its pinned text (A.5): at each new pin every ascription domain edits its file,
  and every act names the new type, although the tokens are unchanged.
- `typ` is matched exactly (A.2, A.3), stricter than RFC 7515's media-type comparison (BY SOURCE);
  the pin says only to verify the expected type (L:2404). An agent token whose issuer writes the long form
  `application/aa-agent+jwt`, legal under RFC 7515, is refused.
- A token or act whose `exp` is not after its `iat` is refused (step 5, A.3). For the token this is stricter than the
  pin, which makes `iat` no validity check (L:2396, L:2409); no honest issuer writes one (INFERENCE).
- Ed25519 and ES256 are quantum-vulnerable; NIST IR 8547 (final 2026-10-27) deprecates ECDSA and EdDSA after 2030 and
  disallows them after 2035 (BY SOURCE). A post-quantum agent key leaves the provider's token key and TLS
  classical until they migrate, and a forger of that key mints agents; the ascription domain's file rests on TLS
  alone, so against such a forger even pinned post-quantum provider keys need an ascription pin. Recommending post-quantum departs from the
  pin's "Ed25519 is RECOMMENDED" (L:516, L:2387).
  The pin names only ML-DSA as a post-quantum `alg` (L:2259); whether an AAuth token may carry an SLH-DSA `cnf.jwk`
  is NOT KNOWN.
- Rejecting small-order keys goes beyond RFC 8032, which allows a cofactored or cofactorless equation
  (§5.1.7 step 3) and warns of disagreement (§8.8); this spec forces neither, so verifiers can split on a key or an
  `R` with a torsion component. Appendix B refuses a small-order key but not a small-order `R`: such a signature
  cannot be made without the key, discloses the key's private scalar to every reader, and is refused by a widely
  used library even for the identity, which both equations accept (MEASURED 2026-12-20). Each of these splits, at
  receipt or on a later re-check (N15), needs a signature crafted by the key's holder.

**Out of scope.** Liability, disputes, judging whether an act does what its user intended (beyond N10's scope check),
acceptance policy; evidence (timestamps, logs, key histories, third-party verification, retention); transitive
delegation, scope narrowing, reply binding beyond N20, an approval-wait signal, group membership protocols; revocation, key
custody, registry APIs, actor type, human presence and consent, registration-time proof of possession, on-chain
enforcement; carriage over MCP, HTTP or payment protocols (A2A later). An ERC-8004 registration file may list the card
URL or `aauth:` identifier under `services` (erc-8004.md:62-71 @6c3989e3); `agentSigner` stays byte-for-byte stable,
never the agent key (N8).

## Still open

- **For a later list:** every check that needs no key or list before any fetch (N7 names
  them one by one); at most one fetch of a document in flight; a record member that tells a pinned
  provider or a pinned ascription from a fetched one; a test
  for "addressed by" where an act was sent to an origin (N20); a way to add a restriction to a file entry later
  (a relying party of this version ignores members it does not know).

- **No limit on cached documents.** This text does not say how many fetched documents a relying party keeps. The
  documents are named by the senders of acts, so a relying party whose policy accepts domains it does not know can
  be made to cache without bound. An implementation bounds its cache itself and does not let a dropped document be
  fetched again within the minute (N7). A rule is planned for the next version.
- **Names:** chosen. All are short and stand under no namespace, the two labels of Appendix E
  (`ascription-trust`, `ascription-agent-token`) included. None is registered anywhere. The media type behind the act's `typ` would be
  `application/ascription-act+jwt` (RFC 7515 §4.1.9); no registration has been requested.
- **Two tokens, one `sub`** (a dual act's second key; N6 does not need it), on which the hybrid wire form (C)
  waits: allowed? NOT KNOWN; AAuth says "the agent's current signing key" (L:545).
- **N9:** OpenID Signature Keys was read on 2026-12-30; the wording of N9 is to be tidied in the next version.
  **Outside cryptographic review**: not done, and no date is set; this draft goes without it.
  Its scope: §3-§5, N1-N20 (N17-N19 and the two kinds of pin among them), B, the approval binding, two tokens for one `sub`, and whether to pin
  Ed25519 verification fully: one equation, plus checks on `R` and the key, and Appendix B's ML-DSA row
  against RFC 9964 and FIPS 204, and Appendix B's SLH-DSA rows against FIPS 205 and the RFC, on registration; the
  post-quantum choice as a whole (N5, B: ML-DSA accepted, SLH-DSA intended, leanSPHINCS a candidate, stateful schemes
  excluded); and message binding for each algorithm accepted or named: whether a key's holder can make one signature
  that verifies for two different acts).

## Appendix A. Wire detail (normative)

**A.1 Key file and token (AAuth).** AAuth agent-provider metadata at `https://operator.example/.well-known/aauth-agent.json`
(in the IANA registry of well-known URIs since 2026-12-22, provisional; MEASURED 2026-12-26): `issuer` and `jwks_uri` (L:2086-2113); `issuer` byte-equals the fetch URL minus
the suffix (L:2063). The agent token is an AAuth agent token (L:547-565) with one added claim, the mark (N18), which
the pin allows (L:565). **Pin:** AAuth Protocol 1.0 draft 00,
`openid/aauth-protocol` @9a92f167, file sha256 `fbeb830c72e8ee16…`; another pin is another type name (A.5), in a new version of this spec, with the
same `ascription-act+jwt`. A platform-wide `ps` meets AAuth (L:498) and N4; N11 keeps it out of `delegators`.

```json
header:  { "alg": "Ed25519", "typ": "aa-agent+jwt", "kid": "SYNTHETIC-op-key-1" }
payload: { "iss": "https://operator.example", "dwk": "aauth-agent.json",
           "sub": "aauth:Qm7tX2vR9cLp4ZsW8nKd3A@operator.example",
           "cnf": { "jwk": { "kty": "OKP", "crv": "Ed25519", "x": "SYNTHETIC-X", "alg": "Ed25519" } },
           "ascription_domain": "operator.example",
           "jti": "SYNTHETIC-t1", "iat": 1797000000, "exp": 1797086400 }
```

The file of N19, at `https://operator.example/.well-known/ascription.json`:

```json
{ "domain": "operator.example", "types": [ { "type": "aauth-1.0-draft-00" } ] }
```

Here the domain is its own provider: no `provider` member, and the mark holds the same domain. A firm whose agents
are vouched for by `operator.example` publishes at `https://firm.example/.well-known/ascription.json`:

```json
{ "domain": "firm.example", "types": [ { "type": "aauth-1.0-draft-00", "provider": "operator.example" } ] }
```

Its agent's token then carries `"ascription_domain": "firm.example"` and its acts
`"ascription": { "domain": "firm.example", "type": "aauth-1.0-draft-00" }`, while `iss` and `sub` keep the host
`operator.example`. The record names `operator.example` as provider and `firm.example` as ascription domain.

**A.2 Parse (step 1).** Compact JWS; every act and token segment is unpadded base64url with no character outside that
alphabet; no duplicate member names at any depth, compared after unescaping, in the bundle or any header or payload;
unknown bundle members are ignored;
`proofs` MAY be absent, which means an empty list; if present it is an array of strings;
`typ` = `ascription-act+jwt`, compared byte for byte, and a sender MUST write it exactly as given; its value is never one
used for an earlier form of the act;
`ascription` per N17;
`thread` and `in_reply_to`, if present, are each a string that is the unpadded base64url encoding of 32
bytes (43 characters); any other value is invalid;
header per N6; `alg` per N5 and policy.
`proof_digests`, if present, is an array of strings, each the unpadded base64url SHA-256 of one proof (43
characters); any other value is invalid.
base64url is unpadded throughout (RFC 7515 §2); a SHA-256 digest is 43 characters.
A base64url value is the one unpadded encoding of its bytes: decoding it and encoding the result gives the same
characters. An act or token segment, a string member that the key's row of Appendix B reads (Ed25519: `x`; ES256: `x`
and `y`; ML-DSA: `pub`) in the agent's key or in the selected provider key, a `proof_digests` digest, or a
`thread` or `in_reply_to` value that is not
such an encoding is invalid; in any pinned key
whose `alg` is an Appendix B row, selected or not, it is a configuration error (A.3). A pinned key without `alg`, or
with another `alg`, is never selected and is not an error for that. Digests, an approval's `act_digest` included, are
compared as strings.
An act or agent-token header containing `crit` is invalid: this spec defines no extension header.
An act or agent-token header containing `b64` is invalid. A header member that no rule of this spec names for that
header is ignored, and is never used to find a key (N8).
A relying party MAY bound the size of a bundle, the number of proofs and the depth of JSON nesting in the bundle, a
header or a payload; a bundle beyond its bound is invalid.
The bundle and every header and payload are well-formed UTF-8; a string containing an unpaired surrogate, escaped or
not, makes it invalid. A byte order mark at the start of the bundle, a header or a payload makes it invalid.
A JSON number at any depth in the bundle object itself, or in an act or agent-token header or payload, application
claims included, whose value converts to positive or negative infinity as an IEEE 754 binary64 number, rounding to
nearest, makes the bundle invalid. A proof is a string here; what it contains is a matter for its own format.
`iat`, `exp` and the token's `nbf` are compared as IEEE 754 binary64 numbers, each converted from its JSON text by
rounding to nearest; the sums and differences these checks take are binary64 too.

**A.3 Agent token (step 2, type `aauth-1.0-draft-00`), per the pin (L:2402-2409).** `typ` `aa-agent+jwt`, compared byte for byte (a sender MUST
write it exactly as given); `dwk` exactly `aauth-agent.json`; `iss` is `https://` plus a host of two or more
dot-separated labels of lowercase `a-z`, `0-9` and `-`, each of 1 to 63 characters, no label starting or ending with
`-`, the last label starting with a letter, the host at most 253 characters, so no IP address or one-label name (the
pin's "valid domain name", L:527; lengths per RFC 5890 §2.3.1, which the pin cites, and RFC 1035 §2.3.4, BY SOURCE;
253 is INFERENCE from RFC 1035's 255 octets); nothing follows the host
(L:2030-2036); build `{iss}/.well-known/aauth-agent.json` yourself, check `issuer`
(L:2063), fetch `jwks_uri` (N9), or use pinned keys only (the key file is read as the file of N19 is: A.2's rules
for JSON, a breach anywhere making it unusable; so is the outer object of a key set, and only its entries are
judged alone); the token's header is judged before any fetch: its `alg` is a row of Appendix B that policy accepts
and its `kid` is a string, anything else invalid; select the one key whose `kid` and `alg` equal the token's;
if none or more than one matches, the token is invalid (none matching is a `kid` miss for N7's one refresh); a key
without `alg` never matches; for that key and `cnf.jwk`, `kty` and, where the row has one, `crv` are present and match `alg` (L:2257) and
Appendix B's checks pass; neither that key nor the agent's key (`cnf.jwk`) has a member named `d` or `priv`, whatever its
`kty`; no other member of either key is read (for example `use`, `key_ops` or a `kid` in `cnf.jwk`),
and a verifier builds each key from the members its Appendix B row names and from no other; signature, with
its row's checks; `iat` and `exp` are present and JSON numbers; `iat` ≤ now + skew; now < `exp`; `iat` < `exp`; `nbf`, if present, is a JSON number and
`nbf` ≤ now + skew, and anything else makes the token invalid; `exp - iat` ≤ policy maximum.
A token with `aud` is invalid unless `aud` is a string equal to one of the relying party's own identifiers, or an array
of strings one of which is; any other `aud` value makes the token invalid. `ascription_domain` is present and as N18
requires; the host of `iss` is the provider's domain, which the ascription domain's file or an ascription pin
must name (N19). Beyond A.2, step 3 and policy, these are
all the checks of the token. No other claim of it is read: a token without `jti`, or with any `ps` or other claim, is
judged by them alone.

In a fetched key set, an entry that cannot be read is not a key and does not spoil the set (the pin, L:2371). An
entry is not unreadable because a member that its row of Appendix B reads (`x`, `y` or `pub`) is absent, is not a
string or is not a base64url value (A.2): it still counts as a key when the token's key is selected, and if it is the
one selected, the token is invalid. An entry is unreadable if it is not a JSON object, or if anything in it breaks A.2's
rules for JSON (for example a duplicate name, an unpaired surrogate or a number that converts to infinity), whichever
member that is in; this is judged first. A pinned entry that cannot be read is a
configuration error: it is refused when it is given.

**A.4 Act.** Example; application claim names (`request`, `action`, `content_sha256`) are illustrative and not defined
by this spec. A request to the data service's origin; the content it refers to travels outside the act and is bound by
its SHA-256 (N2). The service's agent replies with this `iss` as `aud`; a group act carries e.g.
`"aud": "https://chat.example/groups/SYNTHETIC-g42"`.

```json
{ "iss": "aauth:Qm7tX2vR9cLp4ZsW8nKd3A@operator.example", "aud": "https://data.example",
  "ascription": { "domain": "operator.example", "type": "aauth-1.0-draft-00" },
  "iat": 1797000000, "exp": 1797000300, "jti": "SYNTHETIC-7c1e",
  "request": { "action": "summarize", "content_sha256": "SYNTHETIC-DIGEST" } }
```

The reply to it carries `"in_reply_to": "<act_digest of the act above>"`; were that act already part of a
conversation, the reply would carry the same `thread` as it, and otherwise the act above is itself the start,
so the reply's `thread` equals its `in_reply_to`.

**A.5 Identity types.** Only the types below are accepted; a type is added only by a new version of this table. The
design has room for other types; AAuth is the one specified so far.

| `type` | Pinned text | Agent identifier | Provider's word | Key file | Detail |
|---|---|---|---|---|---|
| `aauth-1.0-draft-00` (the name means the pinned text at commit 9a92f167, file sha256 `fbeb830c72e8ee16…`, and no other: a later text under the same title is not this type) | AAuth Protocol 1.0 draft 00 @9a92f167 (A.1) | `aauth:<local>@<host>`, holds the provider's domain | agent token, `typ` `aa-agent+jwt`, `dwk` `aauth-agent.json` | `/.well-known/aauth-agent.json`, then its `jwks_uri` | A.1, A.3, step 3 |

`aauth-1.0-draft-00` defines no further members of a file entry (N19).

**A.6 What a type must meet.** A type enters A.5 only if every item holds for it, shown on paper against its pinned
text:

1. Exact identifier syntax, compared byte for byte, never normalised.
2. Whether its identifier holds the provider's domain. If not, the agent is the triple of provider's domain, type and
   identifier wherever this spec names an agent (record, replay key, N10, N20's sender), and such an identifier is never an `aud`.
3. The provider's word is a signature by a provider key over the agent identifier, the act key with its parameter
   set, an end time and the mark. Hosting a document is not a word.
4. A word of this type can never be read as a word of another: it carries a signed tag of its own.
5. Provider keys come only from pins, or from a document at a path under `/.well-known/` that the relying party
   builds from the provider's domain and from at most one further `https` URL which that document names; no redirect; a fixed
   number of fetches, each under N9.
6. The word has an end, and a word without one is invalid; the type states the longest time a withdrawn key or agent
   can still pass, and that is no longer than under `aauth-1.0-draft-00`.
7. With the bundle, the provider keys and the file of N19 or the ascription pin used, the signatures and the time checks
   as of `verified_at` can be checked again offline (N15; not a second run of §4, §6).
8. Only rows of Appendix B, named in the word; no negotiation; a type adds no row.
9. Every other use of the agent key signs either an input that can never be a compact JWS signing input, or a
   compact JWS whose protected header does not carry `typ` `ascription-act+jwt`. The key is never used through an
   interface that signs bytes or a digest chosen by another party.
10. The word carries the mark (N18).
11. The word names the ascription domain in the mark, offline (N18), and the type says how the provider's domain
    is read from the word.
12. It meets the aims of N3 and N4.

No type may be weaker than `aauth-1.0-draft-00` in items 3 to 7. On-chain identities, `agentSigner` included, are not
identity types (N8, §6).

**A.7 IANA considerations.** This document asks for one registration in the "Well-Known URIs" registry (RFC 8615
§3, §5.1): URI suffix `ascription.json`; the document of N19. Until it is registered, the path is draft-only. Each
identity type uses the path its own text registered.

## Appendix B. Algorithms (normative)

Only the rows below are accepted; anything unlisted is rejected, and a row is added only by a new version of this
table, once its JOSE identifier is registered. Stateful hash-based schemes (LMS/HSS, XMSS) are excluded for acts and
tokens: a reused one-time key state breaks them (NIST IR 8547; SP 800-208). Checks apply to acts (step 4) and agent
tokens (A.3). IANA read 2026-12-20.

| `alg` | Status | Acceptance checks |
|---|---|---|
| `Ed25519` (RFC 8032, RFC 9864) | MUST support | `S` < L (§5.1.7 step 1, §8.4); `A`, `R` decode per §5.1.3 (rejects y ≥ p, no square root, x = 0 with x_0 = 1), so only canonical encodings pass (INFERENCE); `[8]A'` is not the identity, i.e. `A` not of small order (this spec's rule); either equation of RFC 8032 §5.1.7 step 3 |
| `ES256` | SHOULD support | `kty` `EC`, `crv` `P-256` (L:2257) |
| `ML-DSA-44`, `-65`, `-87` (RFC 9964) | SHOULD support | `kty` `AKP`; pure ML-DSA, empty `ctx`, no HashML-DSA (RFC 9964 lines 216-220, §7.2); sizes per its lines 197-205 |

**Pending registration (informative; not rows, so not accepted):** `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`
(FIPS 205; draft-ietf-cose-sphincs-plus-12, IESG-approved 2026-12-17, not in the IANA JOSE registry on
2026-12-20). Key type `AKP`; signature 7856 bytes. SLH-DSA is the intended recommended post-quantum algorithm (N5): after
IANA registers these identifiers, a point release of this spec adds them as rows, with their checks taken from the
published RFC; the names and checks may change before then. An implementation may offer a pending name as an
experiment, off by default and outside conformance.

**Candidate for a later row (informative; not a row, so not accepted):** leanSPHINCS, the stateless hash-based scheme
that the draft EIP-8141 names for transaction signatures (`eip-8141.md:281`, `:305` @1465ee1f). It is not accepted
yet: it is under audit and may change; it has no JOSE identifier (IANA read 2026-12-22) and no defined key form; it
signs only 40-byte messages, and no rule says how a JWS signing input becomes one; and each key has a signing limit
that no relying party can check (BY SOURCE). SLH-DSA stays the first choice (N5). Stateful
schemes stay excluded as above, leanXMSS included.

The pin names RFC 9964's ML-DSA identifiers as `alg` values (L:2259), so an ML-DSA act key needs no token change
(INFERENCE).

## Appendix C. Hybrid acts (informative)

A hybrid act (a classical and a post-quantum signature, both of which must verify: NIST IR 8547 §3.2.2, BY SOURCE)
is intended; none is accepted until its wire form is defined (PENDING, Still open). How `act_digest` is computed for a
hybrid act is decided with that wire form (INFERENCE).

## Appendix D. Example mapping: payment mandates (AP2) (informative)

Payment is one application of attribution among many; this appendix defines nothing for other domains.
A normative profile waits for AP2 to stabilise and a pilot. An open mandate is signed "by the User or a trust list of
Agent Providers" (`specification.md:186-188`) and "bound to a particular Agent" (`agent_authorization.md:396-398`) by
its `cnf` key (`:441-442`): a **standing** proof, settled by AP2's rules, listed in `proof_digests`. Whether an agent may use
its act key as that `cnf` depends on what AP2 makes the key sign (N6; NOT KNOWN). If the `cnf` is another key, the
mandate counts toward a user only by also naming the agent identifier (INFERENCE; whether AP2 can: NOT KNOWN); else the act is the provider's alone and payment still clears. In AP2's
trust-list case the signer is an Agent Provider that the verifier trusts, not the list
(`agent_authorization.md:291-292`, `:306`, BY SOURCE). Such a mandate rests on the word of that Agent Provider, which is normally this spec's provider too, and
counts toward a user only if the relying party binds that provider's key to that user by its own means (N10)
(INFERENCE).

## Appendix E. Discovery and traps (informative)

Discovery finds an agent before the first contact; this spec checks a message after it arrives. Discovery never
authenticates an agent, a listing never proves a message, and nothing discovered feeds §4 (the file of N19 is not
discovery: it names no agent): `/.well-known/agent-card.json` for one
representative agent (IANA permanent, MEASURED 2026-12-18), `/.well-known/ai-catalog.json` for many (K:1788-1803; not
in IANA); personal agents are never listed (a card, if any, at an ordinary path, RFC 8615 §3). ARD is optional (hosted
context, A:91-93); this spec can be its trust framework (A:210-218): `trustSchema`
`{"identifier": "ascription-trust", "version": "1"}`, no `governanceUri`, the token as attestation
`{"type": "ascription-agent-token", "uri": "data:application/jwt,<agent token>"}`, the manifest signed with
`did-web-v1` (K:979-1065), the only use of `did.json`. Manifest and act keys never verify each other's objects.
A signed manifest still needs `did.json`: its signature is checked by the procedure its `profile` names, with no
other inferred (K:981-986), and `did-web-v1` is the only profile the catalog text defines (K:905-906, K:1202). The
file of N19 cannot take that place as it stands: it holds no key and no path. A profile of our own would be
possible (K:988-990) but would put manifest keys in or behind that file, against N19, and is not proposed. A manifest need not be signed at all (K:673). An unmarked listed token shows vouching for AAuth access
only.
A listed token is a snapshot §4 never reads; it shows its provider's vouching (the host of `iss`) only if it passes
the checks of A.3 and step 3 that need no act (the split of `sub`, the form of `iss`, signature and times), and
that is the contributor's vouching only where that host equals the `contributor`'s. A mark shows that provider's yes
to acts in the marked domain's name, never that domain's own word, which is its file (N19); without the mark the
token shows no yes to signing acts (INFERENCE, from A:200).

Traps (INFERENCE): digesting a re-serialised act; a per-instance replay store, one keyed by
`aud`, or any write before the last check; trusting header `alg` over `cnf.jwk.alg`, or a card's key; following a
key-file redirect or fetching membership from `aud`; accepting `EdDSA`, a key without `alg`, or an unlisted `alg`;
normalising `aud`; failing an act for a proof that does not count; serving stale keys while the provider is down;
trusting a library's "verify" for the named Ed25519 checks; accepting `crit`; matching `typ` loosely;
taking the provider from `ascription`, or the ascription domain from the agent identifier; naming the provider or the ascription
domain when only the provider's word verified; accepting, under an ascription pin, a provider the pin does not name; reading a malformed `provider` as absent; trying a second type when the named one fails;
reading a path, URL or key from the file of N19; obeying its cache headers beyond the maximum age; fetching the file
when an ascription pin holds the answer, or skipping it because only keys are pinned; showing an `in_reply_to` as an answer without an own record of the act it names; digesting
the signature into `in_reply_to`.

## Appendix F. Reasons for the design (informative)

- **An envelope of its own.** A credential on a web request is for the server that gets the request: may this caller
  do this here? A message between agents, people and businesses often passes servers that are not its recipient, so
  its proof travels with it: which agent signed this, who vouches for that agent, and in whose name does it speak? The two work together; one
  opens the door, the other signs the letter. No new cryptography: the envelope is a JWS.
- **What a signature shows.** To the recipient, at receipt: the holder of this agent's key signed exactly this, for
  this recipient or group; the provider vouched for that key and marked the agent for the ascription domain, and
  that domain's file named the provider (through DNS and web
  certificates, unless pinned). Not shown: that the content is true, who first wrote it, that the key was not stolen,
  that the agent was not tricked, that a person read or approved it, or anything to a third party later. The time is
  the sender's own clock.
- **Provider, not operator.** A relying party can check who vouched for an agent's key and signed its token. It
  cannot check who runs the agent. So the checked role has its own name, the provider (AAuth's agent provider), and
  "operator" keeps its plain meaning, the one who runs the agent, which this spec never claims to show.
- **The ascription domain apart from the provider.** Who vouches for an agent and in whose name it speaks are two
  questions. A firm on a rented platform speaks in its own name; the platform still answers for the key. Each side
  confirms the other: the provider's signature names the domain, and the domain's file names the provider. Where a
  domain is its own provider, the two are one and nothing is added.
- **The `ascription` claim.** The message says where to look, and that domain lets the recipient check it. With
  identity types whose identifier holds no domain, nothing else in the message would say it.
- **The file.** It is where a domain says how messages in its name are checked: which provider vouches for its agents, and
  with which identity type. That is what lets other types be added without a new
  envelope; and publishing it is the domain's yes to this spec (as strong as control of that file,
  §6; with pins, the relying party's pin stands in its place). It names types, never paths: with a free path,
  anyone able to upload a file to the site could point to a key list of their own.
- **One type per message, signed.** An ascription domain may list several types; each act signs which one it uses, so no relay
  can move it to another, and a verifier never tries a second.
- **The mark.** Without it, any agent of the domain that holds only an access credential could be used to sign acts,
  and a recipient would name a provider that never agreed. The mark is per agent and inside the provider's own
  signature.
- **The domain inside the mark.** The yes then says what it is a yes to, and one offline comparison serves
  every type: the act's domain equals the domain in the word. A domain cannot claim agents whose provider never named
  it, and a provider cannot speak for a domain whose file does not name it (within the limits of §6).
- **N6 as a rule about signing inputs.** The AAuth agent key signs requests too. A second identity for acts would
  make standing proofs that name the first one useless. A request signature cannot verify as an act (INFERENCE, §6),
  and `typ` separates acts from other tokens under the same key. The mark, not `typ`, shows the provider's yes.
- **Conversations and answers by digest.** Chat systems and agent frameworks each have their own names for a
  conversation. The digest of a signed act is the one name that every party holding the act computes alike (hybrid
  acts: C, pending), so none has to be shared.
  It leaves out the signature because a signature can be made again or, for some algorithms, altered by anyone,
  and members of a group would then hold different names for one message. What is signed is only the sender's
  claim; what makes it a fact is the recipient's own record of the act named.
- **Cost against the earlier way.** One more claim in every act, one file per ascription domain, one more request on a
  cold cache, and every AAuth provider changes how it issues tokens for agents that sign acts; until a second type
  is specified, the file's type member has one value. In return: the
  domain's yes and the provider's yes per agent; a firm on a platform speaks in its own name; one rule against a
  false name for every type; room for other types.
