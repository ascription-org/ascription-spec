// The synthetic cases behind `vectors/`.
//
// Every case starts from one ordinary valid bundle and changes one thing. The expected verdict is written by
// hand here; the generator never asks the verifier what to expect. All keys are synthetic (tools/synthetic.ts).

import { createHash } from "node:crypto";
import {
  ED_IDENTITY_NONCANONICAL,
  b64u,
  ed25519AddLToS,
  ed25519Key,
  ed25519SignWithIdentityR,
  es256Key,
  mlDsaKey,
  mlDsaSignWithContext,
  slhDsaKey,
  slhDsaSignWithContext,
  signCompact,
  signCompactRaw,
  type SyntheticKey,
} from "./synthetic.ts";
import { isDomainName } from "../src/domain.ts";

export const NAMES = {
  actTyp: "ascription-act+jwt",
  actMember: "signed_act",
  tokenMember: "agent_token",
  proofsMember: "proofs",
  proofsClaim: "proof_digests",
  nonceClaim: "nonce",
  markClaim: "ascription_domain",
  threadClaim: "thread",
  replyClaim: "in_reply_to",
  typeAauth: "aauth-1.0-draft-00",
} as const;

export const KEY_LABELS = {
  providerEd: "SYNTHETIC provider key 1 (Ed25519). Published. Never use.",
  providerEc: "SYNTHETIC provider key 2 (ES256). Published. Never use.",
  otherProvider: "SYNTHETIC other provider key (Ed25519). Published. Never use.",
  agentEd: "SYNTHETIC agent key 1 (Ed25519). Published. Never use.",
  agentEc: "SYNTHETIC agent key 2 (ES256). Published. Never use.",
  otherAgent: "SYNTHETIC other agent key (Ed25519). Published. Never use.",
  user1: "SYNTHETIC user key 1 (Ed25519). Published. Never use.",
  user2: "SYNTHETIC user key 2 (ES256). Published. Never use.",
  providerMl44: "SYNTHETIC provider key 3 (ML-DSA-44). Published. Never use.",
  agentMl44: "SYNTHETIC agent key 3 (ML-DSA-44). Published. Never use.",
  agentMl65: "SYNTHETIC agent key 4 (ML-DSA-65). Published. Never use.",
  agentMl87: "SYNTHETIC agent key 5 (ML-DSA-87). Published. Never use.",
  providerSlhSha2: "SYNTHETIC provider key 4 (SLH-DSA-SHA2-128s). Published. Never use.",
  agentSlhSha2: "SYNTHETIC agent key 6 (SLH-DSA-SHA2-128s). Published. Never use.",
  agentSlhShake: "SYNTHETIC agent key 7 (SLH-DSA-SHAKE-128s). Published. Never use.",
} as const;

const K = {
  providerEd: ed25519Key(KEY_LABELS.providerEd),
  providerEc: es256Key(KEY_LABELS.providerEc),
  otherProvider: ed25519Key(KEY_LABELS.otherProvider),
  agentEd: ed25519Key(KEY_LABELS.agentEd),
  agentEc: es256Key(KEY_LABELS.agentEc),
  otherAgent: ed25519Key(KEY_LABELS.otherAgent),
  user1: ed25519Key(KEY_LABELS.user1),
  user2: es256Key(KEY_LABELS.user2),
  providerMl44: mlDsaKey(KEY_LABELS.providerMl44, "ML-DSA-44"),
  agentMl44: mlDsaKey(KEY_LABELS.agentMl44, "ML-DSA-44"),
  agentMl65: mlDsaKey(KEY_LABELS.agentMl65, "ML-DSA-65"),
  agentMl87: mlDsaKey(KEY_LABELS.agentMl87, "ML-DSA-87"),
  providerSlhSha2: slhDsaKey(KEY_LABELS.providerSlhSha2, "SLH-DSA-SHA2-128s"),
  agentSlhSha2: slhDsaKey(KEY_LABELS.agentSlhSha2, "SLH-DSA-SHA2-128s"),
  agentSlhShake: slhDsaKey(KEY_LABELS.agentSlhShake, "SLH-DSA-SHAKE-128s"),
};

/** The identity point (0, 1): a key of small order. */
const ED_IDENTITY_KEY = (() => { const b = new Uint8Array(32); b[0] = 1; return b; })();

const NOW = 1797000100;
const OPERATOR = "https://operator.example";
const DOMAIN = "operator.example";
const TYPE = NAMES.typeAauth;
const fileUrl = (domain: string): string => `https://${domain}/.well-known/ascription.json`;
const KEY_FILE = `${OPERATOR}/.well-known/aauth-agent.json`;
const KEY_SET = `${OPERATOR}/.well-known/jwks.json`;
const AGENT = "aauth:Qm7tX2vR9cLp4ZsW8nKd3A@operator.example";
const RP_ORIGIN = "https://data.example";
const RP_AGENT = "aauth:Zk3pW8nKd3AQm7tX2vR9cL@service-operator.example";
const GROUP = "https://chat.example/groups/SYNTHETIC-g42";
const KID = "SYNTHETIC-op-key-1";
const USER_ISSUER = "https://users.example";
const OTHER_USER_ISSUER = "https://other-users.example";
// The id the TEST-ONLY proof format gives a user: the JSON text of the pair (issuer, user), so that no two
// distinct pairs give the same string (step 8). The join belongs to that format, not to the specification.
const userId = (issuer: string, user: string): string => JSON.stringify([issuer, user]);
const USER1 = userId(USER_ISSUER, "SYNTHETIC-user-1");
const USER2 = userId(USER_ISSUER, "SYNTHETIC-user-2");
const PROOF_TYP = "synthetic-test-proof+jws";

type Obj = Record<string, unknown>;

interface ProofSpec {
  key: SyntheticKey;
  payload: Obj;
  /** Standing proofs only: whether its digest goes into `proof_digests`. Default true. */
  listed?: boolean;
}

interface Build {
  now: number;
  relyingParty: Obj;
  policy: Obj;
  pins: Record<string, Obj[]>;
  /** Ascription pins: for each ascription domain, the pairs of provider and type the relying party pinned. */
  ascriptionPins: Record<string, Obj[]>;
  /** What the simulated web answers, by URL. A URL that is absent answers 404. */
  documents: Record<string, { status?: number; body: string }>;
  /** Documents already in the relying party's cache, by URL, with their age in seconds. */
  cachedDocuments: Record<string, { body: string; ageSeconds: number }>;
  /** The URLs the check may request, in order. Default: none. */
  fetches: string[];
  tokenSigner: SyntheticKey;
  tokenHeader: Obj;
  tokenPayload: Obj;
  rawToken?: string;
  actSigner: SyntheticKey;
  actHeader: Obj;
  actPayload: Obj;
  /** Exact JSON text for a segment, where JSON.stringify cannot write it (duplicate names). */
  rawActHeaderJson?: string;
  rawActPayloadJson?: string;
  rawTokenPayloadJson?: string;
  /** Exact bytes for the act's payload, already base64url, where no JSON text can write them (ill-formed UTF-8). */
  rawActPayloadB64?: string;
  /** Changes the signed act afterwards (signature edits, re-encoding). */
  actTransform?: (act: string) => string;
  standing: ProofSpec[];
  approvals: ProofSpec[];
  /** Extra proof strings, built once the act and token exist. */
  extraProofs?: (parts: { act: string; token: string }) => string[];
  /** Replaces the proof strings just before the bundle is written (a relay swapping a proof). */
  proofsTransform?: (proofs: string[]) => string[];
  /** Replaces the value of `proof_digests`. */
  claimOverride?: { value: unknown };
  /** Replaces the value of `proofs`. */
  proofsMemberOverride?: { value: unknown };
  bundleExtra: Obj;
  bundleTransform?: (text: string, obj: Obj) => string;
  proofState: { users: Record<string, Obj>; tied: string[] };
  issuedNonces: string[];
  /** Nonces the relying party issued for another use than acts. They are never put into the act store. */
  noncesIssuedForOtherUses?: string[];
}

function base(): Build {
  return {
    now: NOW,
    relyingParty: { origin: RP_ORIGIN },
    policy: {},
    pins: { [OPERATOR]: [{ ...K.providerEd.jwk, kid: KID }] },
    ascriptionPins: { [DOMAIN]: [{ provider: DOMAIN, type: TYPE }] },
    documents: {},
    cachedDocuments: {},
    fetches: [],
    tokenSigner: K.providerEd,
    tokenHeader: { alg: "Ed25519", typ: "aa-agent+jwt", kid: KID },
    tokenPayload: {
      iss: OPERATOR,
      dwk: "aauth-agent.json",
      sub: AGENT,
      cnf: { jwk: { ...K.agentEd.jwk } },
      [NAMES.markClaim]: DOMAIN,
      jti: "SYNTHETIC-t1",
      iat: 1797000000,
      exp: 1797086400,
    },
    actSigner: K.agentEd,
    actHeader: { alg: "Ed25519", typ: NAMES.actTyp },
    actPayload: {
      iss: AGENT,
      aud: RP_ORIGIN,
      ascription: { domain: DOMAIN, type: TYPE },
      iat: 1797000000,
      exp: 1797000300,
      jti: "SYNTHETIC-7c1e",
      request: { action: "summarize", content_sha256: sha256b64u("SYNTHETIC content bytes") },
    },
    standing: [],
    approvals: [],
    bundleExtra: {},
    proofState: { users: { [USER1]: { ...K.user1.jwk }, [USER2]: { ...K.user2.jwk } }, tied: [] },
    issuedNonces: [],
  };
}

function sha256b64u(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("base64url");
}

const raw = (jsonText: string): string => b64u(new TextEncoder().encode(jsonText));

function proofString(spec: ProofSpec): string {
  return signCompact(spec.key, { alg: spec.key.alg, typ: PROOF_TYP }, spec.payload);
}

const standingProof = (user: 1 | 2, over: Obj = {}): ProofSpec => ({
  key: user === 1 ? K.user1 : K.user2,
  payload: {
    issuer: USER_ISSUER,
    user: `SYNTHETIC-user-${user}`,
    kind: "standing",
    agent: AGENT,
    nbf: 1796000000,
    exp: 1798000000,
    actions: ["summarize"],
    ...over,
  },
});

const approvalProof = (user: 1 | 2, over: Obj = {}): ProofSpec => ({
  key: user === 1 ? K.user1 : K.user2,
  payload: {
    issuer: USER_ISSUER,
    user: `SYNTHETIC-user-${user}`,
    kind: "approval",
    agent: AGENT,
    nbf: 1796000000,
    exp: 1798000000,
    actions: ["summarize"],
    ...over,
  },
});

interface Rendered {
  bundle: string;
  actDigest: string;
  agent: unknown;
  provider: unknown;
  ascription: unknown;
  type: unknown;
  thread: unknown;
  replyTo: unknown;
}

function render(b: Build): Rendered {
  const token =
    b.rawToken ??
    (b.rawTokenPayloadJson !== undefined
      ? signCompactRaw(b.tokenSigner, raw(JSON.stringify(b.tokenHeader)), raw(b.rawTokenPayloadJson))
      : signCompact(b.tokenSigner, b.tokenHeader, b.tokenPayload));

  const standing = b.standing.map(proofString);
  const actPayload: Obj = { ...b.actPayload };
  if (b.claimOverride !== undefined) {
    actPayload[NAMES.proofsClaim] = b.claimOverride.value;
  } else if (b.standing.some((s) => s.listed !== false)) {
    actPayload[NAMES.proofsClaim] = b.standing.flatMap((s, i) => (s.listed === false ? [] : [sha256b64u(standing[i]!)]));
  }
  let act =
    b.rawActHeaderJson !== undefined || b.rawActPayloadJson !== undefined || b.rawActPayloadB64 !== undefined
      ? signCompactRaw(
          b.actSigner,
          raw(b.rawActHeaderJson ?? JSON.stringify(b.actHeader)),
          b.rawActPayloadB64 ?? raw(b.rawActPayloadJson ?? JSON.stringify(actPayload)),
        )
      : signCompact(b.actSigner, b.actHeader, actPayload);
  if (b.actTransform !== undefined) act = b.actTransform(act);
  const actDigest = createHash("sha256").update(act.split(".").slice(0, 2).join("."), "ascii").digest("base64url");

  const approvals = b.approvals.map((a) =>
    proofString({ ...a, payload: { act_digest: actDigest, ...a.payload } }),
  );
  let proofs = [...standing, ...approvals, ...(b.extraProofs?.({ act, token }) ?? [])];
  if (b.proofsTransform !== undefined) proofs = b.proofsTransform(proofs);

  const obj: Obj = { [NAMES.actMember]: act, [NAMES.tokenMember]: token };
  if (b.proofsMemberOverride !== undefined) obj[NAMES.proofsMember] = b.proofsMemberOverride.value;
  else if (proofs.length > 0) obj[NAMES.proofsMember] = proofs;
  Object.assign(obj, b.bundleExtra);
  let bundle = JSON.stringify(obj);
  if (b.bundleTransform !== undefined) bundle = b.bundleTransform(bundle, obj);
  const claim = actPayload["ascription"] as Obj | undefined;
  const iss = b.tokenPayload["iss"];
  return {
    bundle,
    actDigest,
    agent: actPayload["iss"],
    provider: typeof iss === "string" ? iss.slice("https://".length) : iss, // the record names the bare domain
    ascription: claim?.["domain"],
    type: claim?.["type"],
    thread: actPayload[NAMES.threadClaim],
    replyTo: actPayload[NAMES.replyClaim],
  };
}

type Mut = (b: Build) => void;
type Delegators = Array<{ id: string; basis: string[] }>;

interface CaseDef {
  id: string;
  rules: string[];
  about: string;
  expect: "valid" | string; // "valid", or the reason code of an invalid verdict
  delegators?: Delegators;
  mut?: Mut;
  /** Bundles accepted first, against the same store, each from the base with its own change. */
  before?: Mut[];
  /** Bundles checked first against the same cache and store, whatever their verdict. */
  earlier?: Mut[];
}

export interface VectorCase {
  id: string;
  rules: string[];
  about: string;
  now: number;
  relyingParty: Obj;
  policy: Obj;
  pinnedKeys: Record<string, Obj[]>;
  ascriptionPins: Record<string, Obj[]>;
  documents: Record<string, { status?: number; body: string }>;
  cachedDocuments: Record<string, { body: string; ageSeconds: number }>;
  proofState: { users: Record<string, Obj>; tied: string[] };
  issuedNonces: string[];
  noncesIssuedForOtherUses?: string[];
  before: string[];
  /** Bundles checked first, against the same cache and store; their verdicts are not part of the case. */
  earlier?: string[];
  bundle: string;
  expect: ({ valid: false; reason: string } | { valid: true; tier: string; record: Obj }) & { fetches: string[] };
}

const cases: CaseDef[] = [];
const ok = (id: string, rules: string[], about: string, mut?: Mut, delegators?: Delegators, before?: Mut[]): void => {
  cases.push({ id, rules, about, expect: "valid", ...(mut ? { mut } : {}), ...(delegators ? { delegators } : {}), ...(before ? { before } : {}) });
};
const bad = (id: string, rules: string[], about: string, reason: string, mut: Mut, before?: Mut[]): void => {
  cases.push({ id, rules, about, expect: reason, mut, ...(before ? { before } : {}) });
};

const swapAlgEs256: Mut = (b) => {
  b.actSigner = K.agentEc;
  b.actHeader = { alg: "ES256", typ: NAMES.actTyp };
  (b.tokenPayload["cnf"] as Obj)["jwk"] = { ...K.agentEc.jwk };
};
const providerEs256: Mut = (b) => {
  b.tokenSigner = K.providerEc;
  b.tokenHeader = { alg: "ES256", typ: "aa-agent+jwt", kid: KID };
  b.pins = { [OPERATOR]: [{ ...K.providerEc.jwk, kid: KID }] };
};
const cnfJwk = (b: Build): Obj => (b.tokenPayload["cnf"] as Obj)["jwk"] as Obj;
/** The same agent identifier in the token's `sub` and the act's `iss`. */
const setAgent = (b: Build, id: string): void => { b.tokenPayload["sub"] = id; b.actPayload["iss"] = id; };
/** Another provider host, everywhere it appears: the token's `iss`, the host in the agent identifier, the pins. */
const setProvider = (b: Build, host: string): void => {
  const iss = `https://${host}`;
  b.tokenPayload["iss"] = iss;
  setAgent(b, `aauth:Qm7tX2vR9cLp4ZsW8nKd3A@${host}`);
  b.pins = { [iss]: b.pins[OPERATOR]! };
  // The ascription domain stays `operator.example`; its pin names the new provider, where that is a domain name.
  if (isDomainName(host)) b.ascriptionPins = { [DOMAIN]: [{ provider: host, type: TYPE }] };
};
const resign = (act: string, f: (sig: Uint8Array, input: Uint8Array) => Uint8Array): string => {
  const [h, p, s] = act.split(".") as [string, string, string];
  const input = new TextEncoder().encode(`${h}.${p}`);
  return `${h}.${p}.${b64u(f(new Uint8Array(Buffer.from(s, "base64url")), input))}`;
};

// ───────────────────────── valid acts ─────────────────────────

ok("valid-ed25519", ["step 1-8", "tier: provider alone"], "An ordinary act: Ed25519 act key, Ed25519 provider key, addressed to the relying party's origin.");
ok("valid-es256", ["Appendix B ES256", "step 4"], "ES256 act key and ES256 provider key.", (b) => { swapAlgEs256(b); providerEs256(b); });
ok("valid-es256-act-ed25519-token", ["Appendix B", "step 4"], "ES256 act key under an Ed25519 provider key: the two algorithms are independent.", swapAlgEs256);
ok("valid-aud-agent-identifier", ["section 3 To", "step 5"], "Addressed to the relying party's own agent identifier.", (b) => { b.relyingParty = { agentId: RP_AGENT }; b.actPayload["aud"] = RP_AGENT; });
ok("valid-aud-group", ["N16", "step 5"], "Addressed to a group the relying party is a member of.", (b) => { b.relyingParty = { agentId: RP_AGENT, groupIds: [GROUP] }; b.actPayload["aud"] = GROUP; });
ok("valid-unknown-bundle-member-ignored", ["A.2"], "An unknown bundle member is ignored.", (b) => { b.bundleExtra = { "SYNTHETIC-extra": { any: ["thing", 1] } }; });
ok("valid-iat-ahead-within-skew", ["step 5"], "`iat` is 60 s ahead of the clock: exactly the default skew.", (b) => { b.actPayload["iat"] = NOW + 60; b.actPayload["exp"] = NOW + 200; });
ok("valid-lifetime-exactly-5-minutes", ["step 5", "defaults"], "`exp - iat` is exactly the default maximum of 5 minutes.", (b) => { b.actPayload["iat"] = NOW; b.actPayload["exp"] = NOW + 300; });
ok("valid-jti-128-bytes", ["step 5"], "`jti` is exactly 128 bytes.", (b) => { b.actPayload["jti"] = "j".repeat(128); });
ok("valid-jti-1-byte", ["section 3", "step 5"], "`jti` is one byte: the shortest allowed.", (b) => { b.actPayload["jti"] = "j"; });
ok("valid-iat-exp-fractional", ["section 3"], "`iat` and `exp` are JSON numbers with a fraction. A sender SHOULD write integers; a number that is not one is still a number.", (b) => { b.actPayload["iat"] = 1797000000.5; b.actPayload["exp"] = 1797000300.25; });
ok("valid-exp-written-with-exponent", ["section 3"], "`exp` is written as `1.7970003e9`: the same JSON number as 1797000300.", (b) => { b.rawActPayloadJson = JSON.stringify(b.actPayload).replace('"exp":1797000300', '"exp":1.7970003e9'); });
ok("valid-local-every-allowed-character", ["step 3"], "The part of `sub` between `aauth:` and the last `@` uses a letter of each case, a digit and each of `-`, `_`, `+`, `.`.", (b) => { setAgent(b, "aauth:Az09-_+.@operator.example"); });
ok("valid-local-255-characters", ["step 3"], "That part is exactly 255 characters.", (b) => { setAgent(b, `aauth:${"a".repeat(255)}@operator.example`); });
ok("valid-iss-four-labels", ["A.3"], "The provider's host has four labels, with digits and a hyphen; one label starts with a digit. Only the last label must start with a letter.", (b) => { setProvider(b, "agents-1.2nd.operator.example"); });
ok("valid-proofs-member-empty-array", ["A.2"], "`proofs` is present and empty: the same as absent.", (b) => { b.proofsMemberOverride = { value: [] }; });
ok("valid-proofs-claim-empty-array", ["A.2"], "`proof_digests` is an empty array: nothing is listed.", (b) => { b.claimOverride = { value: [] }; });
ok("valid-key-without-alg-beside-the-key", ["A.3"], "The key set holds a key with the token's `kid` and no `alg`, beside the provider's key. A key without `alg` never matches, so exactly one key matches.", (b) => { const { alg: _a, ...noAlg } = K.otherProvider.jwk; b.pins = { [OPERATOR]: [{ ...noAlg, kid: KID }, { ...K.providerEd.jwk, kid: KID }] }; });
ok("valid-nonce-required", ["step 5", "step 7"], "The relying party requires a nonce; the act carries one it issued.", (b) => { b.policy = { requireNonce: true }; b.issuedNonces = ["SYNTHETIC-nonce-1"]; b.actPayload[NAMES.nonceClaim] = "SYNTHETIC-nonce-1"; });
ok("valid-nonce-not-required-ignored", ["step 5"], "A nonce claim the relying party did not require is not checked.", (b) => { b.actPayload[NAMES.nonceClaim] = "SYNTHETIC-unknown"; });
ok("valid-nonce-not-required-not-a-string", ["step 5"], "A nonce claim that is a number, where the relying party requires no nonce: it is an application claim and is not read.", (b) => { b.actPayload[NAMES.nonceClaim] = 7; });
ok("valid-provider-in-policy", ["N8"], "The provider is in the relying party's list.", (b) => { b.policy = { accept: [{ provider: DOMAIN }, { provider: "other.example" }] }; });
ok("valid-token-kid-shared-by-two-algs", ["A.3"], "The key set holds two keys with the token's `kid`, of different `alg`; exactly one matches the token's `kid` and `alg`.", (b) => { b.pins = { [OPERATOR]: [{ ...K.providerEc.jwk, kid: KID }, { ...K.providerEd.jwk, kid: KID }] }; });
ok("valid-key-set-with-unusable-other-key", ["A.3", "L:2371"], "Another member of the key set names an algorithm this code does not know; it is not selected and does not matter.", (b) => { b.pins = { [OPERATOR]: [{ kty: "AKP", alg: "SYNTHETIC-UNKNOWN-ALG", kid: "SYNTHETIC-other", pub: "AAAA" }, { kty: "AKP", alg: "SYNTHETIC-UNKNOWN-ALG", kid: KID, pub: "AAAA" }, { ...K.providerEd.jwk, kid: KID }] }; });
ok("valid-same-jti-other-agent", ["step 7"], "The same `jti` from a different agent is a different replay key.", undefined, undefined, [
  (b) => { const id = "aauth:Xy9cLp4ZsW8nKd3AQm7tX2@operator.example"; b.tokenPayload["sub"] = id; b.actPayload["iss"] = id; },
]);

// ───────────────────────── proofs (section 5) ─────────────────────────

ok("proof-standing-counts", ["N10", "tier: user and provider"], "A standing proof, listed in `proof_digests`, counts toward its user.", (b) => { b.standing = [standingProof(1)]; }, [{ id: USER1, basis: ["standing"] }]);
ok("proof-approval-counts", ["N10", "N12"], "An approval that names this act's `act_digest`, for a user the relying party's state ties to the act.", (b) => { b.approvals = [approvalProof(1)]; b.proofState.tied = [USER1]; }, [{ id: USER1, basis: ["approval"] }]);
ok("proof-standing-and-approval-one-user", ["N10", "step 8"], "A standing proof and an approval from the same user: the user counts once, with both bases.", (b) => { b.standing = [standingProof(1)]; b.approvals = [approvalProof(1)]; b.proofState.tied = [USER1]; }, [{ id: USER1, basis: ["standing", "approval"] }]);
ok("proof-two-users", ["N10", "step 8"], "Standing proofs from two users, the second signed with ES256.", (b) => { b.standing = [standingProof(1), standingProof(2)]; }, [{ id: USER1, basis: ["standing"] }, { id: USER2, basis: ["standing"] }]);
ok("proof-same-user-twice-counts-once", ["N10"], "Two standing proofs from one user: one entry.", (b) => { b.standing = [standingProof(1), standingProof(1, { actions: ["summarize", "translate"] })]; }, [{ id: USER1, basis: ["standing"] }]);
ok("proof-same-user-name-two-issuers", ["step 8"], "Two proofs give the same user name under two issuers. The id is qualified by the issuer, so they are two users.", (b) => { b.standing = [standingProof(1), { key: K.user2, payload: { ...standingProof(1).payload, issuer: OTHER_USER_ISSUER } }]; b.proofState.users = { ...b.proofState.users, [userId(OTHER_USER_ISSUER, "SYNTHETIC-user-1")]: { ...K.user2.jwk } }; }, [{ id: USER1, basis: ["standing"] }, { id: userId(OTHER_USER_ISSUER, "SYNTHETIC-user-1"), basis: ["standing"] }]);
ok("proof-ids-that-a-plain-join-would-merge", ["step 8"], "Two pairs, (`https://users.example`, `a#b`) and (`https://users.example#a`, `b`), which a join with `#` alone would turn into one string. They are two users.", (b) => { b.standing = [{ key: K.user1, payload: { ...standingProof(1).payload, user: "a#b" } }, { key: K.user2, payload: { ...standingProof(1).payload, issuer: `${USER_ISSUER}#a`, user: "b" } }]; b.proofState.users = { [userId(USER_ISSUER, "a#b")]: { ...K.user1.jwk }, [userId(`${USER_ISSUER}#a`, "b")]: { ...K.user2.jwk } }; }, [{ id: userId(USER_ISSUER, "a#b"), basis: ["standing"] }, { id: userId(`${USER_ISSUER}#a`, "b"), basis: ["standing"] }]);
ok("proof-ids-differ-only-in-unicode-form", ["step 8"], "Two user names that look alike: one writes the accented letter as one code point (U+00E9), the other as a letter and a combining accent (U+0065 U+0301). The bytes differ, so they are two users; nothing is normalised.", (b) => { b.standing = [{ key: K.user1, payload: { ...standingProof(1).payload, user: "SYNTHETIC-us\u00e9r" } }, { key: K.user2, payload: { ...standingProof(1).payload, user: "SYNTHETIC-use\u0301r" } }]; b.proofState.users = { [userId(USER_ISSUER, "SYNTHETIC-us\u00e9r")]: { ...K.user1.jwk }, [userId(USER_ISSUER, "SYNTHETIC-use\u0301r")]: { ...K.user2.jwk } }; }, [{ id: userId(USER_ISSUER, "SYNTHETIC-us\u00e9r"), basis: ["standing"] }, { id: userId(USER_ISSUER, "SYNTHETIC-use\u0301r"), basis: ["standing"] }]);
ok("proof-names-act-key", ["N10"], "The proof names the agent's act key, not its identifier.", (b) => { const { agent: _a, ...rest } = standingProof(1).payload; b.standing = [{ key: K.user1, payload: { ...rest, agent_key: { ...K.agentEd.jwk } } }]; }, [{ id: USER1, basis: ["standing"] }]);
ok("proof-not-listed-is-skipped", ["N10", "section 2"], "A standing proof whose digest is not in `proof_digests` does not count; the act stays valid, provider alone.", (b) => { b.standing = [{ ...standingProof(1), listed: false }]; });
ok("proof-expired-is-skipped", ["N10", "Appendix E traps"], "A proof out of date does not count and does not fail the act.", (b) => { b.standing = [standingProof(1, { exp: NOW })]; });
ok("proof-not-yet-valid-is-skipped", ["N10"], "A proof not yet in date does not count: its start is 61 s ahead of the clock, one second beyond the default skew.", (b) => { b.standing = [standingProof(1, { nbf: NOW + 61 })]; });
ok("proof-other-agent-is-skipped", ["N10"], "A proof that names another agent does not count.", (b) => { b.standing = [standingProof(1, { agent: "aauth:Xy9cLp4ZsW8nKd3AQm7tX2@operator.example" })]; });
ok("proof-names-other-key-is-skipped", ["N10"], "A proof that names another key, and no identifier, does not count.", (b) => { const { agent: _a, ...rest } = standingProof(1).payload; b.standing = [{ key: K.user1, payload: { ...rest, agent_key: { ...K.otherAgent.jwk } } }]; });
ok("proof-out-of-scope-is-skipped", ["N10"], "A proof whose scope does not cover the act does not count.", (b) => { b.standing = [standingProof(1, { actions: ["translate"] })]; });
ok("proof-key-not-bound-to-user-is-skipped", ["N10"], "A proof signed by a key the relying party has not bound to that user does not count.", (b) => { b.standing = [{ ...standingProof(1), key: K.otherAgent }]; });
ok("proof-unknown-user-is-skipped", ["N10"], "A proof for a user the relying party has bound no key to does not count.", (b) => { b.standing = [standingProof(1, { user: "SYNTHETIC-user-9" })]; });
ok("proof-bearer-is-skipped", ["N11"], "A proof any holder could present never counts.", (b) => { b.standing = [standingProof(1, { bearer: true })]; });
ok("proof-signed-by-act-key-is-skipped", ["N11"], "A proof signed by the act key never counts, even if the relying party has bound that key to a user.", (b) => { b.standing = [{ ...standingProof(1), key: K.agentEd }]; b.proofState.users = { [USER1]: { ...K.agentEd.jwk } }; });
ok("proof-act-offered-as-proof-is-skipped", ["N11"], "The act itself, listed and offered as a proof, never counts.", (b) => { b.extraProofs = ({ act }) => [act]; });
ok("proof-token-offered-as-proof-is-skipped", ["N11"], "The agent token offered as a proof never counts.", (b) => { b.extraProofs = ({ token }) => [token]; });
ok("proof-other-act-offered-as-proof-is-skipped", ["N11"], "Another signed act (here, one by a user's key with the act type) is never a proof.", (b) => { b.extraProofs = () => [signCompact(K.user1, { alg: "Ed25519", typ: NAMES.actTyp }, standingProof(1).payload)]; b.claimOverride = { value: [sha256b64u(signCompact(K.user1, { alg: "Ed25519", typ: NAMES.actTyp }, standingProof(1).payload))] }; });
ok("proof-unknown-format-is-skipped", ["section 5"], "A string in a format the relying party does not verify does not count.", (b) => { b.extraProofs = () => ["SYNTHETIC opaque proof in an unknown format"]; });
ok("approval-other-act-digest-is-skipped", ["N12"], "An approval that names another act's digest does not count.", (b) => { b.approvals = [approvalProof(1, { act_digest: sha256b64u("another act") })]; b.proofState.tied = [USER1]; });
ok("approval-user-not-tied-is-skipped", ["N10"], "An approval for a user the relying party's own state does not tie to this act does not count.", (b) => { b.approvals = [approvalProof(1)]; });
ok("approval-without-digest-is-skipped", ["N12"], "An approval that names no act does not count.", (b) => { b.approvals = [approvalProof(1, { act_digest: null })]; b.proofState.tied = [USER1]; });

// ───────────────────────── step 1: parse (A.2) ─────────────────────────

bad("bundle-not-json", ["step 1", "A.2"], "The bundle is not JSON.", "step1.bundle-json", (b) => { b.bundleTransform = (t) => t.slice(0, -1); });
bad("bundle-is-array", ["step 1"], "The bundle is an array.", "step1.bundle-not-object", (b) => { b.bundleTransform = (t) => `[${t}]`; });
bad("bundle-duplicate-member", ["A.2"], "The bundle has two members with the act's name.", "step1.bundle-json", (b) => { b.bundleTransform = (t, o) => `{${JSON.stringify(NAMES.actMember)}:"x",${t.slice(1)}`; });
bad("bundle-duplicate-member-escaped", ["A.2"], "The duplicate name is written with a \\u escape.", "step1.bundle-json", (b) => { b.bundleTransform = (t) => `{"\\u0061gent_token":"x",${t.slice(1)}`; });
bad("bundle-duplicate-unknown-member", ["A.2"], "A duplicate name among unknown members.", "step1.bundle-json", (b) => { b.bundleTransform = (t) => `${t.slice(0, -1)},"x":1,"x":2}`; });
bad("bundle-no-act", ["step 1", "section 2"], "No act member.", "step1.act-member", (b) => { b.bundleTransform = (_t, o) => JSON.stringify({ [NAMES.tokenMember]: o[NAMES.tokenMember] }); });
bad("bundle-no-token", ["step 1", "step 2"], "No token member: there is no other source for the agent key.", "step1.token-member", (b) => { b.bundleTransform = (_t, o) => JSON.stringify({ [NAMES.actMember]: o[NAMES.actMember] }); });
bad("bundle-act-not-string", ["step 1"], "The act member is an object.", "step1.act-member", (b) => { b.bundleTransform = (_t, o) => JSON.stringify({ ...o, [NAMES.actMember]: { jws: o[NAMES.actMember] } }); });
bad("bundle-string-with-unpaired-surrogate", ["A.2"], "An unknown bundle member holds a string with an unpaired surrogate, written as the escape `\\ud800`.", "step1.bundle-json", (b) => { b.bundleTransform = (t) => `${t.slice(0, -1)},"SYNTHETIC-extra":"\\ud800"}`; });
bad("act-payload-escaped-unpaired-surrogate", ["A.2"], "An application claim in the act's payload holds an unpaired surrogate written as an escape; the signature is correct.", "step1.act-jws", (b) => { b.rawActPayloadJson = `${JSON.stringify(b.actPayload).slice(0, -1)},"SYNTHETIC-note":"\\udc00"}`; });
bad("act-payload-unpaired-surrogate-bytes", ["A.2"], "The same, not escaped: the payload's bytes hold ED A0 80, a surrogate written as if it were UTF-8. The payload is not well-formed UTF-8; the signature is correct.", "step1.act-jws", (b) => { const head = new TextEncoder().encode(`${JSON.stringify(b.actPayload).slice(0, -1)},"SYNTHETIC-note":"`); b.rawActPayloadB64 = b64u(new Uint8Array([...head, 0xed, 0xa0, 0x80, 0x22, 0x7d])); });
bad("token-payload-escaped-unpaired-surrogate", ["A.2"], "The token's payload holds a string with an unpaired surrogate; the provider's signature is correct.", "step1.token-jws", (b) => { b.rawTokenPayloadJson = `${JSON.stringify(b.tokenPayload).slice(0, -1)},"SYNTHETIC-note":"\\ud800"}`; });
bad("act-exp-outside-double-range", ["section 3", "A.2"], "`exp` is written as `1e999`, outside the range of an IEEE 754 double; the signature is correct.", "step1.act-jws", (b) => { b.rawActPayloadJson = JSON.stringify(b.actPayload).replace('"exp":1797000300', '"exp":1e999'); });
bad("token-exp-outside-double-range", ["section 3", "A.3"], "The token's `exp` is written as `1e999`; the provider's signature is correct.", "step1.token-jws", (b) => { b.rawTokenPayloadJson = JSON.stringify(b.tokenPayload).replace('"exp":1797086400', '"exp":1e999'); });
bad("bundle-proofs-not-array", ["A.2"], "`proofs` is a string.", "step1.proofs-member", (b) => { b.proofsMemberOverride = { value: "x" }; });
bad("bundle-proof-not-string", ["A.2"], "A `proofs` element is an object.", "step1.proofs-member", (b) => { b.proofsMemberOverride = { value: [{ proof: "x" }] }; });
bad("act-two-segments", ["A.2"], "The act has two segments.", "step1.act-jws", (b) => { b.actTransform = (a) => a.split(".").slice(0, 2).join("."); });
bad("act-padded-base64url", ["A.2"], "The act's signature segment is padded.", "step1.act-jws", (b) => { b.actTransform = (a) => `${a}==`; });
bad("act-standard-base64-character", ["A.2"], "The act's signature segment has a `+`.", "step1.act-jws", (b) => { b.actTransform = (a) => `${a.slice(0, -2)}+A`; });
bad("act-header-duplicate-name", ["A.2"], "The act header has `alg` twice.", "step1.act-jws", (b) => { b.rawActHeaderJson = `{"alg":"none","alg":"Ed25519","typ":"${NAMES.actTyp}"}`; });
bad("act-payload-duplicate-name", ["A.2"], "The act payload has `aud` twice; the signature is correct.", "step1.act-jws", (b) => { b.rawActPayloadJson = JSON.stringify(b.actPayload).replace('"aud":', '"aud":"https://other.example","aud":'); });
bad("token-payload-duplicate-name", ["A.2"], "The token payload has `sub` twice; the provider's signature is correct.", "step1.token-jws", (b) => { b.rawTokenPayloadJson = JSON.stringify(b.tokenPayload).replace('"sub":', '"sub":"aauth:other@operator.example","sub":'); });
bad("token-not-jws", ["A.2"], "The token is not a compact JWS.", "step1.token-jws", (b) => { b.rawToken = "SYNTHETIC-not-a-token"; });
bad("act-typ-missing", ["A.2", "section 3"], "The act header has no `typ`.", "step1.act-header", (b) => { b.actHeader = { alg: "Ed25519" }; });
bad("act-typ-is-token-typ", ["A.2"], "The act header's `typ` is the agent token's.", "step1.act-header", (b) => { b.actHeader = { alg: "Ed25519", typ: "aa-agent+jwt" }; });
bad("act-typ-other-case", ["A.2"], "The act header's `typ` differs in case.", "step1.act-header", (b) => { b.actHeader = { alg: "Ed25519", typ: NAMES.actTyp.toUpperCase() }; });
bad("act-typ-long-form", ["A.2", "section 6"], "The act header's `typ` carries an `application/` prefix. RFC 7515 would compare the two as equal; this check compares bytes.", "step1.act-header", (b) => { b.actHeader = { alg: "Ed25519", typ: `application/${NAMES.actTyp}` }; });
for (const name of ["jwk", "jku", "kid", "x5u", "x5c"]) {
  bad(`act-header-${name}`, ["N6"], `The act header contains \`${name}\`.`, "step1.act-header", (b) => { b.actHeader = { ...b.actHeader, [name]: name === "jwk" ? { ...K.agentEd.jwk } : name === "x5c" ? ["AAAA"] : "SYNTHETIC" }; });
}
for (const alg of ["none", "EdDSA", "HS256", "RS256", "ES384"]) {
  bad(`act-alg-${alg.toLowerCase()}`, ["N5", "Appendix B"], `The act's \`alg\` is \`${alg}\`, which is not a row of Appendix B.`, "step1.act-header", (b) => { b.actHeader = { ...b.actHeader, alg }; });
}
for (const alg of ["HSS-LMS", "XMSS"]) {
  bad(`act-alg-stateful-${alg.toLowerCase()}`, ["Appendix B", "stateful hash-based schemes excluded"], `The act's \`alg\` is \`${alg}\`, a name for a stateful hash-based scheme. There is no such row; it is refused like any unlisted value, also when the policy names it.`, "step1.act-header", (b) => { b.actHeader = { ...b.actHeader, alg }; b.policy = { actAlgs: [alg, "Ed25519"] }; });
}
bad("act-alg-refused-by-policy", ["N5"], "The act's `alg` is a row the relying party's policy does not accept.", "step1.act-header", (b) => { swapAlgEs256(b); b.policy = { actAlgs: ["Ed25519"] }; });
bad("act-header-crit", ["A.2"], "The act header lists a critical extension.", "step1.act-header", (b) => { b.actHeader = { ...b.actHeader, crit: ["b64"], b64: false }; });

// ───────────────────────── step 2: agent token (A.3) ─────────────────────────

bad("token-typ-wrong", ["A.3"], "The token's `typ` is not `aa-agent+jwt`.", "step2.token-header", (b) => { b.tokenHeader = { ...b.tokenHeader, typ: "JWT" }; });
bad("token-no-kid", ["A.3"], "The token header has no `kid`.", "step2.token-header", (b) => { b.tokenHeader = { alg: "Ed25519", typ: "aa-agent+jwt" }; });
bad("token-alg-eddsa", ["N5", "L:2255"], "The token's `alg` is the polymorphic `EdDSA`.", "step2.token-header", (b) => { b.tokenHeader = { ...b.tokenHeader, alg: "EdDSA" }; });
bad("token-alg-refused-by-policy", ["N5"], "The token's `alg` is a row the relying party's policy does not accept for tokens.", "step2.token-header", (b) => { b.policy = { tokenAlgs: ["ES256"] }; });
bad("token-typ-long-form", ["A.3", "section 6"], "The token's `typ` is the long form `application/aa-agent+jwt`, legal under RFC 7515 and refused here.", "step2.token-header", (b) => { b.tokenHeader = { ...b.tokenHeader, typ: "application/aa-agent+jwt" }; });
bad("token-typ-other-case", ["A.3"], "The token's `typ` differs in case.", "step2.token-header", (b) => { b.tokenHeader = { ...b.tokenHeader, typ: "AA-AGENT+JWT" }; });
bad("token-header-crit", ["A.2"], "The token header lists a critical extension.", "step2.token-header", (b) => { b.tokenHeader = { ...b.tokenHeader, crit: ["x"], x: 1 }; });
bad("token-dwk-wrong", ["A.3"], "`dwk` names another document.", "step2.dwk", (b) => { b.tokenPayload["dwk"] = "aauth-person.json"; });
bad("token-dwk-missing", ["A.3"], "No `dwk`.", "step2.dwk", (b) => { delete b.tokenPayload["dwk"]; });
for (const [id, iss] of [["port", "https://operator.example:8443"], ["trailing-slash", "https://operator.example/"], ["path", "https://operator.example/agents"], ["http", "http://operator.example"], ["uppercase", "https://Operator.example"], ["userinfo", "https://u@operator.example"]] as const) {
  bad(`token-iss-${id}`, ["A.3", "L:2030-2036"], `The token's \`iss\` is \`${iss}\`: not \`https://\` plus a lowercase host and nothing more.`, "step2.iss", (b) => { b.tokenPayload["iss"] = iss; b.pins = { [iss]: b.pins[OPERATOR]! }; });
}
for (const [id, host, why] of [
  ["ipv4", "192.0.2.1", "an IPv4 address (a documentation address)"],
  ["ipv6", "[2001:db8::1]", "an IPv6 address (a documentation address)"],
  ["one-label", "localhost", "a one-label name"],
  ["last-label-number", "operator.example.7", "a name whose last label is a number"],
  ["last-label-starts-with-digit", "operator.1example", "a name whose last label starts with a digit"],
  ["hex-labels", "0x7f.0x1", "two labels that some URL parsers read as an IPv4 address"],
  ["label-starts-with-hyphen", "-operator.example", "a label that starts with `-`"],
  ["label-ends-with-hyphen", "operator-.example", "a label that ends with `-`"],
  ["empty-label", "operator..example", "an empty label"],
  ["trailing-dot", "operator.example.", "a trailing dot, so the last label is empty"],
  ["underscore", "oper_ator.example", "a character outside `a-z`, `0-9` and `-`"],
] as const) {
  bad(`token-iss-host-${id}`, ["A.3"], `The provider's host is \`${host}\`: ${why}. The agent identifier and the pinned keys use the same host, so only this rule fails.`, "step2.iss", (b) => { setProvider(b, host); });
}
bad("token-no-cnf", ["A.3"], "The token has no `cnf`.", "step2.cnf", (b) => { delete b.tokenPayload["cnf"]; });
bad("token-cnf-has-d", ["A.3"], "`cnf.jwk` carries a private member `d`.", "step2.cnf-private", (b) => { cnfJwk(b)["d"] = b64u(K.agentEd.secret); });
bad("token-cnf-has-priv", ["A.3"], "An Ed25519 `cnf.jwk` carries a member `priv`, the name of the private member of `AKP` keys. A.3 refuses both names on a key of any type.", "step2.cnf-private", (b) => { cnfJwk(b)["priv"] = b64u(K.agentEd.secret); });
bad("token-cnf-no-alg", ["A.3", "L:2254"], "`cnf.jwk` has no `alg`.", "step2.cnf-alg", (b) => { delete cnfJwk(b)["alg"]; });
bad("token-cnf-alg-eddsa", ["A.3", "L:2255"], "`cnf.jwk.alg` is `EdDSA`.", "step2.cnf-alg", (b) => { cnfJwk(b)["alg"] = "EdDSA"; });
bad("token-cnf-crv-mismatch", ["A.3", "L:2257"], "`cnf.jwk` has `crv` that disagrees with its `alg`.", "step2.cnf-key", (b) => { cnfJwk(b)["crv"] = "Ed448"; });
bad("token-cnf-kty-mismatch", ["A.3", "L:2257"], "`cnf.jwk` has `kty` that disagrees with its `alg`.", "step2.cnf-key", (b) => { cnfJwk(b)["kty"] = "EC"; });
bad("token-cnf-small-order-key", ["Appendix B Ed25519"], "`cnf.jwk` is the identity point: a key of small order. A forged signature under it passes a permissive verifier.", "step2.cnf-key", (b) => { cnfJwk(b)["x"] = b64u(ED_IDENTITY_KEY); });
bad("token-cnf-noncanonical-key", ["Appendix B Ed25519"], "`cnf.jwk` is written with y >= p. (Not isolated: this encoding is also of small order; the decoder is tested directly in test/.)", "step2.cnf-key", (b) => { cnfJwk(b)["x"] = b64u(ED_IDENTITY_NONCANONICAL); });
bad("token-expired", ["A.3"], "The clock equals the token's `exp`: `now < exp` fails. No skew applies to `exp`.", "step2.exp", (b) => { b.tokenPayload["exp"] = NOW; b.tokenPayload["iat"] = NOW - 3600; });
bad("token-iat-beyond-skew", ["A.3"], "The token's `iat` is 61 s ahead of the clock.", "step2.iat", (b) => { b.tokenPayload["iat"] = NOW + 61; b.tokenPayload["exp"] = NOW + 3600; });
bad("token-lifetime-over-24h", ["A.3", "defaults"], "The token's `exp - iat` is one second more than 24 hours.", "step2.lifetime", (b) => { b.tokenPayload["exp"] = 1797000000 + 86401; });
bad("token-exp-is-string", ["A.3"], "The token's `exp` is a string.", "step2.times", (b) => { b.tokenPayload["exp"] = "1797086400"; });
bad("token-provider-not-in-policy", ["N7", "N8"], "The provider is not in the relying party's list.", "step2.policy", (b) => { b.policy = { accept: [{ provider: "other.example" }] }; });
bad("token-provider-policy-empty-list", ["N8", "section 4 defaults"], "The relying party's list of accepted providers is empty. Section 4: such a list accepts none; it is not the same as no policy.", "step2.policy", (b) => { b.policy = { accept: [] }; });
bad("token-provider-policy-exact-string", ["N8"], "The relying party's list holds the provider as `https://operator.example`, not as the bare domain; matching is by exact string.", "step2.policy", (b) => { b.policy = { accept: [{ provider: OPERATOR }] }; });
bad("token-signature-s-plus-l", ["Appendix B Ed25519", "A.3"], "The token's signature has S replaced by S + L.", "step2.token-signature-form", (b) => { b.rawToken = resign(signCompact(b.tokenSigner, b.tokenHeader, b.tokenPayload), (s) => ed25519AddLToS(s)); });
bad("token-no-keys-for-issuer", ["step 2", "N8"], "The relying party has pinned no keys for this provider, and the provider's key file is not there: one request, then invalid.", "step2.token-invalid", (b) => { b.pins = { "https://other.example": b.pins[OPERATOR]! }; b.fetches = [KEY_FILE]; });
bad("token-kid-not-in-key-set", ["A.3", "N7"], "No key with the token's `kid`: a `kid` miss. Pinned keys are not refreshed.", "step2.token-invalid", (b) => { b.tokenHeader = { ...b.tokenHeader, kid: "SYNTHETIC-op-key-2" }; });
bad("token-two-keys-same-kid-same-alg", ["A.3"], "Two keys with the token's `kid` and its `alg`: no single key is selected.", "step2.token-invalid", (b) => { b.pins = { [OPERATOR]: [{ ...K.providerEd.jwk, kid: KID }, { ...K.otherProvider.jwk, kid: KID }] }; });
bad("token-key-alg-differs", ["A.3", "N7"], "The only key with the token's `kid` has another `alg`: no key matches, which is a `kid` miss. Pinned keys are not refreshed.", "step2.token-invalid", (b) => { b.pins = { [OPERATOR]: [{ ...K.providerEc.jwk, kid: KID }] }; });
bad("token-provider-key-no-alg", ["A.3", "L:2369"], "The provider's key has no `alg` member. A key without `alg` never matches.", "step2.token-invalid", (b) => { const { alg: _a, ...k } = K.providerEd.jwk; b.pins = { [OPERATOR]: [{ ...k, kid: KID }] }; });
bad("token-provider-key-small-order", ["Appendix B Ed25519", "A.3"], "The provider's key is of small order.", "step2.token-invalid", (b) => { b.pins = { [OPERATOR]: [{ ...K.providerEd.jwk, x: b64u(ED_IDENTITY_KEY), kid: KID }] }; });
bad("token-signed-by-another-key", ["A.3", "N8"], "The token is signed by a key that is not the provider's.", "step2.token-equation-failed", (b) => { b.tokenSigner = K.otherProvider; });
bad("token-payload-changed", ["A.3"], "The token's payload was changed after signing (another act key put in `cnf`).", "step2.token-equation-failed", (b) => { const good = signCompact(b.tokenSigner, b.tokenHeader, b.tokenPayload); const forged = signCompact(K.otherProvider, b.tokenHeader, { ...b.tokenPayload, cnf: { jwk: { ...K.otherAgent.jwk } } }); b.rawToken = `${forged.split(".").slice(0, 2).join(".")}.${good.split(".")[2]}`; b.actSigner = K.otherAgent; });

// ───────────────────────── step 3: bind ─────────────────────────

bad("bind-iss-differs-from-sub", ["step 3", "L:543"], "The act's `iss` differs from the token's `sub` in the case of one letter.", "step3.iss-sub", (b) => { b.actPayload["iss"] = AGENT.replace("Qm7", "qm7"); });
bad("bind-act-iss-missing", ["step 3"], "The act has no `iss`.", "step3.iss-sub", (b) => { delete b.actPayload["iss"]; });
bad("bind-sub-without-at", ["step 3"], "`sub` has no `@`.", "step3.no-at", (b) => { const id = "aauth:SYNTHETIC.operator.example"; b.tokenPayload["sub"] = id; b.actPayload["iss"] = id; });
bad("bind-sub-scheme-uppercase", ["step 3"], "`sub` starts with `AAUTH:`.", "step3.scheme", (b) => { const id = AGENT.replace("aauth:", "AAUTH:"); b.tokenPayload["sub"] = id; b.actPayload["iss"] = id; });
bad("bind-sub-no-scheme", ["step 3"], "`sub` has no `aauth:` prefix.", "step3.scheme", (b) => { const id = AGENT.replace("aauth:", ""); b.tokenPayload["sub"] = id; b.actPayload["iss"] = id; });
bad("bind-local-empty", ["step 3"], "Nothing stands between `aauth:` and the `@`.", "step3.local", (b) => { setAgent(b, "aauth:@operator.example"); });
bad("bind-local-256-characters", ["step 3"], "The part between `aauth:` and the last `@` is 256 characters.", "step3.local", (b) => { setAgent(b, `aauth:${"a".repeat(256)}@operator.example`); });
bad("bind-local-with-at", ["step 3"], "`sub` contains two `@`. It is split at the last one, and the part before then holds an `@`, which reads like another provider's agent.", "step3.local", (b) => { setAgent(b, "aauth:SYNTHETIC@other.example@operator.example"); });
bad("bind-local-with-space", ["step 3"], "That part holds a space.", "step3.local", (b) => { setAgent(b, "aauth:SYNTHETIC agent@operator.example"); });
bad("bind-local-with-colon", ["step 3"], "That part holds a second `aauth:`.", "step3.local", (b) => { setAgent(b, "aauth:aauth:SYNTHETIC@operator.example"); });
bad("bind-local-with-direction-change", ["step 3"], "That part holds U+202E, a character that changes the direction text is shown in.", "step3.local", (b) => { setAgent(b, "aauth:SYNTHETIC\u202eelpmaxe@operator.example"); });
bad("bind-local-with-non-ascii-letter", ["step 3"], "That part holds a letter outside ASCII (U+00E9).", "step3.local", (b) => { setAgent(b, "aauth:SYNTH\u00e9TIC@operator.example"); });
bad("bind-local-with-newline", ["step 3"], "That part ends with a line feed.", "step3.local", (b) => { setAgent(b, "aauth:SYNTHETIC\n@operator.example"); });
bad("bind-sub-other-host", ["step 3", "N8"], "The provider vouches for an identifier under another provider's host.", "step3.host", (b) => { const id = "aauth:Qm7tX2vR9cLp4ZsW8nKd3A@other.example"; b.tokenPayload["sub"] = id; b.actPayload["iss"] = id; });
bad("bind-sub-host-uppercase", ["step 3"], "The host in `sub` differs from the host of `iss` in case; the comparison is by bytes.", "step3.host", (b) => { const id = "aauth:Qm7tX2vR9cLp4ZsW8nKd3A@Operator.example"; b.tokenPayload["sub"] = id; b.actPayload["iss"] = id; });
bad("bind-sub-host-suffix", ["step 3"], "The host in `sub` only ends with the provider's host.", "step3.host", (b) => { const id = "aauth:Qm7tX2vR9cLp4ZsW8nKd3A@evil-operator.example"; b.tokenPayload["sub"] = id; b.actPayload["iss"] = id; });

// ───────────────────────── step 4: act signature ─────────────────────────

bad("act-alg-differs-from-cnf", ["step 4", "Appendix E traps"], "The act header says `ES256`; `cnf.jwk.alg` is `Ed25519`.", "step4.alg", (b) => { b.actHeader = { alg: "ES256", typ: NAMES.actTyp }; });
bad("act-signed-by-another-key", ["step 4", "N8"], "The act is signed by a key that is not the token's `cnf.jwk`.", "step4.signature", (b) => { b.actSigner = K.otherAgent; });
bad("act-payload-changed", ["step 4", "N2"], "The act's payload was changed after signing.", "step4.signature", (b) => { b.actTransform = (a) => { const [h, , s] = a.split("."); return `${h}.${raw(JSON.stringify({ ...b.actPayload, request: { action: "delete" } }))}.${s}`; }; });
bad("act-signature-s-plus-l", ["Appendix B Ed25519"], "S is replaced by S + L. A verifier that reduces S would accept it.", "step4.signature-form", (b) => { b.actTransform = (a) => resign(a, (s) => ed25519AddLToS(s)); });
bad("act-signature-noncanonical-r", ["Appendix B Ed25519"], "R is the identity written with y >= p, and S is correct for those bytes. A permissive verifier accepts it.", "step4.signature-form", (b) => { b.actTransform = (a) => resign(a, (_s, input) => ed25519SignWithIdentityR(K.agentEd, input, ED_IDENTITY_NONCANONICAL)); });
bad("act-signature-63-bytes", ["Appendix B"], "The signature is 63 bytes.", "step4.signature-form", (b) => { b.actTransform = (a) => resign(a, (s) => s.subarray(0, 63)); });
bad("act-es256-signature-changed", ["Appendix B ES256", "step 4"], "One bit of an ES256 signature is flipped.", "step4.signature", (b) => { swapAlgEs256(b); b.actTransform = (a) => resign(a, (s) => { const o = new Uint8Array(s); o[40] = o[40]! ^ 1; return o; }); });

// ───────────────────────── ML-DSA rows (experimental) ─────────────────────────

const actMlDsa = (key: SyntheticKey): Mut => (b) => {
  b.actSigner = key;
  b.actHeader = { alg: key.alg, typ: NAMES.actTyp };
  (b.tokenPayload["cnf"] as Obj)["jwk"] = { ...key.jwk };
};
const providerMlDsa: Mut = (b) => {
  b.tokenSigner = K.providerMl44;
  b.tokenHeader = { alg: "ML-DSA-44", typ: "aa-agent+jwt", kid: KID };
  b.pins = { [OPERATOR]: [{ ...K.providerMl44.jwk, kid: KID }] };
};

ok("valid-ml-dsa-44-act-and-token", ["Appendix B ML-DSA", "N5"], "A post-quantum act under a post-quantum token: ML-DSA-44 for both.", (b) => { actMlDsa(K.agentMl44)(b); providerMlDsa(b); });
ok("valid-ml-dsa-65-act-ed25519-token", ["Appendix B ML-DSA", "N5"], "An ML-DSA-65 act key under an Ed25519 provider key.", actMlDsa(K.agentMl65));
ok("valid-ml-dsa-87-act-ed25519-token", ["Appendix B ML-DSA"], "An ML-DSA-87 act key under an Ed25519 provider key.", actMlDsa(K.agentMl87));
ok("valid-ed25519-act-ml-dsa-44-token", ["Appendix B ML-DSA"], "An Ed25519 act key under an ML-DSA-44 provider key.", providerMlDsa);
ok("valid-policy-requires-post-quantum", ["N5"], "The relying party requires a post-quantum algorithm for the act and for the token; both are ML-DSA-44.", (b) => { actMlDsa(K.agentMl44)(b); providerMlDsa(b); b.policy = { actAlgs: ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], tokenAlgs: ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] }; });
bad("policy-requires-post-quantum-act", ["N5"], "The relying party requires a post-quantum act; the act is Ed25519.", "step1.act-header", (b) => { b.policy = { actAlgs: ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] }; });
bad("policy-requires-post-quantum-token", ["N5"], "The relying party requires a post-quantum token; the act is ML-DSA-44 but the token is Ed25519.", "step2.token-header", (b) => { actMlDsa(K.agentMl44)(b); b.policy = { tokenAlgs: ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] }; });
bad("ml-dsa-cnf-kty-not-akp", ["Appendix B ML-DSA"], "`cnf.jwk` has `alg` ML-DSA-44 and `kty` OKP.", "step2.cnf-key", (b) => { actMlDsa(K.agentMl44)(b); cnfJwk(b)["kty"] = "OKP"; });
bad("ml-dsa-cnf-pub-wrong-size", ["Appendix B ML-DSA", "RFC 9964 sizes"], "`cnf.jwk` says ML-DSA-44 and carries a public key of the ML-DSA-65 size.", "step2.cnf-key", (b) => { actMlDsa(K.agentMl44)(b); cnfJwk(b)["pub"] = K.agentMl65.jwk["pub"]; });
bad("ml-dsa-cnf-has-priv", ["A.3"], "An ML-DSA `cnf.jwk`, an `AKP` key, carries its private member `priv`. (The value here is 32 synthetic bytes, not the key's seed.)", "step2.cnf-private", (b) => { actMlDsa(K.agentMl44)(b); cnfJwk(b)["priv"] = b64u(new Uint8Array(32).fill(7)); });
bad("ml-dsa-cnf-has-d", ["A.3"], "An ML-DSA `cnf.jwk` carries a member `d`, the name of the private member of other key types (32 synthetic bytes). A.3 refuses both names on a key of any type.", "step2.cnf-private", (b) => { actMlDsa(K.agentMl44)(b); cnfJwk(b)["d"] = b64u(new Uint8Array(32).fill(7)); });
bad("ml-dsa-act-alg-differs-from-cnf", ["step 4"], "The act header says ML-DSA-65; `cnf.jwk.alg` is ML-DSA-44.", "step4.alg", (b) => { actMlDsa(K.agentMl44)(b); b.actHeader = { alg: "ML-DSA-65", typ: NAMES.actTyp }; });
bad("ml-dsa-signature-wrong-size", ["Appendix B ML-DSA", "RFC 9964 sizes"], "The signature is one byte short.", "step4.signature-form", (b) => { actMlDsa(K.agentMl44)(b); b.actTransform = (a) => resign(a, (s) => s.subarray(0, s.length - 1)); });
bad("ml-dsa-signature-changed", ["Appendix B ML-DSA", "step 4"], "One bit of the signature is flipped.", "step4.signature", (b) => { actMlDsa(K.agentMl44)(b); b.actTransform = (a) => resign(a, (s) => { const o = new Uint8Array(s); o[100] = o[100]! ^ 1; return o; }); });
bad("ml-dsa-signature-with-context", ["Appendix B ML-DSA", "RFC 9964 L:216"], "The signature was made with a non-empty context string. A verifier given that context would accept it.", "step4.signature", (b) => { actMlDsa(K.agentMl44)(b); b.actTransform = (a) => resign(a, (_s, input) => mlDsaSignWithContext(K.agentMl44, input, new TextEncoder().encode("SYNTHETIC context"))); });
bad("ml-dsa-token-signed-by-another-key", ["A.3"], "An ML-DSA-44 token signed by a key that is not the provider's.", "step2.token-equation-failed", (b) => { providerMlDsa(b); b.tokenSigner = K.agentMl44; });

// ───────────────────────── SLH-DSA (draft identifiers, pending registration; off by default) ─────────────────────────

const SLH = ["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s"];
const optInAct: Mut = (b) => { b.policy = { ...b.policy, actAlgs: ["Ed25519", ...SLH] }; };
const providerSlhDsa: Mut = (b) => {
  b.tokenSigner = K.providerSlhSha2;
  b.tokenHeader = { alg: "SLH-DSA-SHA2-128s", typ: "aa-agent+jwt", kid: KID };
  b.pins = { [OPERATOR]: [{ ...K.providerSlhSha2.jwk, kid: KID }] };
};
const DRAFT = "The identifier is that of draft-ietf-cose-sphincs-plus-12: draft, pending registration.";

ok("valid-slh-dsa-sha2-128s-act-opt-in", ["SLH-DSA (pending registration; outside conformance)", "N5"], `An SLH-DSA-SHA2-128s act under an Ed25519 token; the relying party's policy names the algorithm. ${DRAFT}`, (b) => { actMlDsa(K.agentSlhSha2)(b); optInAct(b); });
ok("valid-slh-dsa-shake-128s-act-opt-in", ["SLH-DSA (pending registration; outside conformance)", "N5"], `An SLH-DSA-SHAKE-128s act under an Ed25519 token; the policy names the algorithm. ${DRAFT}`, (b) => { actMlDsa(K.agentSlhShake)(b); optInAct(b); });
ok("valid-slh-dsa-act-and-token-opt-in", ["SLH-DSA (pending registration; outside conformance)", "N5"], `A hash-based act under a hash-based token (SLH-DSA-SHA2-128s for both); the policy names the algorithm for acts and for tokens. ${DRAFT}`, (b) => { actMlDsa(K.agentSlhSha2)(b); providerSlhDsa(b); b.policy = { actAlgs: SLH, tokenAlgs: SLH }; });
bad("slh-dsa-act-off-by-default", ["SLH-DSA (pending registration; outside conformance)", "N5"], `The same SLH-DSA-SHA2-128s act with no policy: refused, because the draft identifiers are off by default. ${DRAFT}`, "step1.act-header", actMlDsa(K.agentSlhSha2));
bad("slh-dsa-shake-act-off-by-default", ["SLH-DSA (pending registration; outside conformance)", "N5"], `An SLH-DSA-SHAKE-128s act with no policy: refused. ${DRAFT}`, "step1.act-header", actMlDsa(K.agentSlhShake));
bad("slh-dsa-token-off-by-default", ["SLH-DSA (pending registration; outside conformance)", "N5"], "An Ed25519 act under an SLH-DSA-SHA2-128s token, with no policy: refused.", "step2.token-header", providerSlhDsa);
bad("slh-dsa-act-opt-in-does-not-cover-token", ["SLH-DSA (pending registration; outside conformance)", "N5"], "The policy names SLH-DSA for acts only; the token is SLH-DSA too and is refused.", "step2.token-header", (b) => { actMlDsa(K.agentSlhSha2)(b); providerSlhDsa(b); optInAct(b); });
bad("slh-dsa-opt-in-other-parameter-set-only", ["SLH-DSA (pending registration; outside conformance)", "N5"], "The policy names only SLH-DSA-SHAKE-128s; the act is SLH-DSA-SHA2-128s.", "step1.act-header", (b) => { actMlDsa(K.agentSlhSha2)(b); b.policy = { actAlgs: ["SLH-DSA-SHAKE-128s"] }; });
bad("slh-dsa-cnf-kty-not-akp", ["SLH-DSA (pending registration; outside conformance)"], "`cnf.jwk` has an SLH-DSA `alg` and `kty` OKP.", "step2.cnf-key", (b) => { actMlDsa(K.agentSlhSha2)(b); optInAct(b); cnfJwk(b)["kty"] = "OKP"; });
bad("slh-dsa-cnf-pub-wrong-size", ["SLH-DSA (pending registration; outside conformance)", "draft section 4"], "`cnf.jwk.pub` is 31 bytes; the draft fixes 32.", "step2.cnf-key", (b) => { actMlDsa(K.agentSlhSha2)(b); optInAct(b); cnfJwk(b)["pub"] = b64u(Buffer.from(String(K.agentSlhSha2.jwk["pub"]), "base64url").subarray(0, 31)); });
bad("slh-dsa-cnf-has-priv", ["A.3"], "An SLH-DSA `cnf.jwk`, an `AKP` key, carries a member `priv`. (The value is 64 filler bytes, not the key.)", "step2.cnf-private", (b) => { actMlDsa(K.agentSlhSha2)(b); optInAct(b); cnfJwk(b)["priv"] = b64u(new Uint8Array(64).fill(7)); });
bad("slh-dsa-signature-wrong-size", ["SLH-DSA (pending registration; outside conformance)", "draft section 5"], "The signature is 7855 bytes; the draft fixes 7856.", "step4.signature-form", (b) => { actMlDsa(K.agentSlhSha2)(b); optInAct(b); b.actTransform = (a) => resign(a, (s) => s.subarray(0, s.length - 1)); });
bad("slh-dsa-signature-changed", ["SLH-DSA (pending registration; outside conformance)", "step 4"], "One bit of the signature is flipped.", "step4.signature", (b) => { actMlDsa(K.agentSlhSha2)(b); optInAct(b); b.actTransform = (a) => resign(a, (s) => { const o = new Uint8Array(s); o[100] = o[100]! ^ 1; return o; }); });
bad("slh-dsa-wrong-parameter-set-key", ["SLH-DSA (pending registration; outside conformance)", "step 4"], "The act is signed with an SLH-DSA-SHAKE-128s key, and `cnf.jwk` carries that key's 32 bytes, but both the header and `cnf.jwk.alg` say SLH-DSA-SHA2-128s. Sizes cannot tell the two sets apart; the signature does.", "step4.signature", (b) => { actMlDsa(K.agentSlhShake)(b); optInAct(b); b.actHeader = { alg: "SLH-DSA-SHA2-128s", typ: NAMES.actTyp }; cnfJwk(b)["alg"] = "SLH-DSA-SHA2-128s"; });
bad("slh-dsa-act-alg-differs-from-cnf", ["step 4"], "The act header says SLH-DSA-SHAKE-128s; `cnf.jwk.alg` is SLH-DSA-SHA2-128s.", "step4.alg", (b) => { actMlDsa(K.agentSlhSha2)(b); optInAct(b); b.actHeader = { alg: "SLH-DSA-SHAKE-128s", typ: NAMES.actTyp }; });
bad("slh-dsa-signature-with-context", ["SLH-DSA (pending registration; outside conformance)", "draft section 5"], "The signature was made with a non-empty context string. A verifier given that context would accept it.", "step4.signature", (b) => { actMlDsa(K.agentSlhSha2)(b); optInAct(b); b.actTransform = (a) => resign(a, (_s, input) => slhDsaSignWithContext(K.agentSlhSha2, input, new TextEncoder().encode("SYNTHETIC context"))); });
bad("slh-dsa-token-signed-by-another-key", ["A.3"], "An SLH-DSA-SHA2-128s token signed by a key that is not the provider's.", "step2.token-equation-failed", (b) => { providerSlhDsa(b); b.tokenSigner = K.agentSlhSha2; b.policy = { tokenAlgs: SLH }; });

// ───────────────────────── step 5: audience and freshness ─────────────────────────

bad("aud-array", ["step 5"], "`aud` is an array that contains the relying party's origin.", "step5.aud-type", (b) => { b.actPayload["aud"] = [RP_ORIGIN]; });
bad("aud-missing", ["step 5"], "No `aud`.", "step5.aud-type", (b) => { delete b.actPayload["aud"]; });
bad("aud-other-origin", ["step 5"], "Addressed to another origin.", "step5.aud", (b) => { b.actPayload["aud"] = "https://other.example"; });
bad("aud-trailing-slash", ["step 5", "Appendix E traps"], "`aud` is the origin with a trailing slash; `aud` is never normalised.", "step5.aud", (b) => { b.actPayload["aud"] = `${RP_ORIGIN}/`; });
bad("aud-other-case", ["step 5"], "`aud` differs from the origin in case.", "step5.aud", (b) => { b.actPayload["aud"] = "https://Data.example"; });
bad("aud-is-provider-origin", ["section 4 input"], "Addressed to the origin of the platform that runs the relying party's agent. The relying party does not alone answer for that origin, so it is not one of its own identifiers.", "step5.aud", (b) => { b.relyingParty = { agentId: RP_AGENT }; b.actPayload["aud"] = "https://service-operator.example"; });
bad("aud-group-not-a-member", ["N16"], "Addressed to a group the relying party is not a member of.", "step5.aud", (b) => { b.relyingParty = { agentId: RP_AGENT, groupIds: [GROUP] }; b.actPayload["aud"] = "https://chat.example/groups/SYNTHETIC-g43"; });
bad("aud-group-forwarded-to-other-group", ["N16", "section 6"], "An act addressed to one group is presented in another.", "step5.aud", (b) => { b.relyingParty = { agentId: RP_AGENT, groupIds: ["https://chat.example/groups/SYNTHETIC-g43"] }; b.actPayload["aud"] = GROUP; });
bad("aud-group-identifier-is-an-origin", ["N16"], "The relying party's membership state names an identifier with no path beyond `/`; no member counts that form as a group identifier.", "step5.aud", (b) => { b.relyingParty = { agentId: RP_AGENT, groupIds: ["https://chat.example"] }; b.actPayload["aud"] = "https://chat.example"; });
bad("aud-group-identifier-not-https", ["N16"], "The configured group identifier is an `http` URL.", "step5.aud", (b) => { b.relyingParty = { agentId: RP_AGENT, groupIds: ["http://chat.example/groups/SYNTHETIC-g42"] }; b.actPayload["aud"] = "http://chat.example/groups/SYNTHETIC-g42"; });
bad("aud-group-identifier-with-query", ["N16"], "The configured group identifier has a query.", "step5.aud", (b) => { const g = "https://chat.example/groups?id=SYNTHETIC-g42"; b.relyingParty = { agentId: RP_AGENT, groupIds: [g] }; b.actPayload["aud"] = g; });
bad("aud-group-identifier-with-fragment", ["N16"], "The configured group identifier has a fragment.", "step5.aud", (b) => { const g = `${GROUP}#SYNTHETIC`; b.relyingParty = { agentId: RP_AGENT, groupIds: [g] }; b.actPayload["aud"] = g; });
bad("aud-group-identifier-with-user-information", ["N16"], "The configured group identifier has user information.", "step5.aud", (b) => { const g = "https://SYNTHETIC@chat.example/groups/SYNTHETIC-g42"; b.relyingParty = { agentId: RP_AGENT, groupIds: [g] }; b.actPayload["aud"] = g; });
bad("act-expired", ["step 5"], "The clock equals the act's `exp`.", "step5.exp", (b) => { b.actPayload["exp"] = NOW; });
bad("act-iat-beyond-skew", ["step 5"], "`iat` is 61 s ahead of the clock.", "step5.iat", (b) => { b.actPayload["iat"] = NOW + 61; b.actPayload["exp"] = NOW + 200; });
bad("act-lifetime-over-5-minutes", ["step 5", "defaults"], "`exp - iat` is 301 s.", "step5.lifetime", (b) => { b.actPayload["exp"] = 1797000301; });
bad("act-iat-is-string", ["section 3", "step 5"], "`iat` is a string.", "step5.times", (b) => { b.actPayload["iat"] = "1797000000"; });
bad("act-exp-missing", ["step 5"], "No `exp`.", "step5.times", (b) => { delete b.actPayload["exp"]; });
bad("act-jti-129-bytes", ["step 5"], "`jti` is 129 bytes.", "step5.jti", (b) => { b.actPayload["jti"] = "j".repeat(129); });
bad("act-jti-129-bytes-multibyte", ["step 5"], "`jti` is 43 characters of 3 bytes each: 129 bytes.", "step5.jti", (b) => { b.actPayload["jti"] = "\u20ac".repeat(43); });
bad("act-jti-empty", ["section 3", "step 5"], "`jti` is the empty string: fewer than 1 byte.", "step5.jti", (b) => { b.actPayload["jti"] = ""; });
bad("act-jti-missing", ["section 3", "step 5"], "No `jti`.", "step5.jti", (b) => { delete b.actPayload["jti"]; });
bad("act-jti-number", ["step 5"], "`jti` is a number.", "step5.jti", (b) => { b.actPayload["jti"] = 7; });
bad("nonce-required-missing", ["step 5"], "The relying party requires a nonce; the act has none.", "step5.nonce-missing", (b) => { b.policy = { requireNonce: true }; b.issuedNonces = ["SYNTHETIC-nonce-1"]; });
bad("nonce-not-a-string", ["step 5"], "The relying party requires a nonce; the act's `nonce` is a number. A required nonce is a string.", "step5.nonce-type", (b) => { b.policy = { requireNonce: true }; b.issuedNonces = ["7"]; b.actPayload[NAMES.nonceClaim] = 7; });
bad("nonce-issued-for-another-use", ["step 5"], "The act carries a value the relying party did issue, but for another use than acts (`noncesIssuedForOtherUses`). A required nonce is one it issued for acts; such a value is never in the store the check asks.", "step5.nonce", (b) => { b.policy = { requireNonce: true }; b.issuedNonces = ["SYNTHETIC-nonce-1"]; b.noncesIssuedForOtherUses = ["SYNTHETIC-login-nonce-1"]; b.actPayload[NAMES.nonceClaim] = "SYNTHETIC-login-nonce-1"; });
bad("nonce-not-issued", ["step 5"], "The act carries a nonce the relying party did not issue.", "step5.nonce", (b) => { b.policy = { requireNonce: true }; b.issuedNonces = ["SYNTHETIC-nonce-1"]; b.actPayload[NAMES.nonceClaim] = "SYNTHETIC-nonce-2"; });

// ───────────────────────── step 6: listed proofs present ─────────────────────────

bad("listed-proof-missing", ["step 6", "section 2"], "`proof_digests` lists a digest; the bundle has no proofs.", "step6.listed-proof-missing", (b) => { b.claimOverride = { value: [sha256b64u("SYNTHETIC absent proof")] }; });
bad("listed-proof-swapped-by-relay", ["step 6", "N10"], "A relay replaces a listed proof with another user's valid proof.", "step6.listed-proof-missing", (b) => { b.standing = [standingProof(1)]; b.proofsTransform = () => [proofString(standingProof(2))]; });
bad("listed-proof-removed-by-relay", ["step 6"], "A relay removes a listed proof.", "step6.listed-proof-missing", (b) => { b.standing = [standingProof(1)]; b.proofsTransform = () => []; });
bad("proofs-claim-not-array", ["A.2", "step 6"], "`proof_digests` is a string.", "step6.claim-type", (b) => { b.standing = [standingProof(1)]; b.claimOverride = { value: sha256b64u(proofString(standingProof(1))) }; });
bad("proofs-claim-padded-digest", ["A.2", "step 6"], "A `proof_digests` digest is padded base64url.", "step6.claim-type", (b) => { b.standing = [standingProof(1)]; b.claimOverride = { value: [`${sha256b64u(proofString(standingProof(1)))}=`] }; });
bad("proofs-claim-hex-digest", ["A.2", "step 6"], "A `proof_digests` digest is written in hexadecimal.", "step6.claim-type", (b) => { b.standing = [standingProof(1)]; b.claimOverride = { value: [createHash("sha256").update(proofString(standingProof(1))).digest("hex")] }; });
bad("proofs-claim-digest-42-characters", ["A.2", "step 6"], "A `proof_digests` digest has lost its last character: 42 characters.", "step6.claim-type", (b) => { b.standing = [standingProof(1)]; b.claimOverride = { value: [sha256b64u(proofString(standingProof(1))).slice(0, 42)] }; });
bad("proofs-claim-element-not-string", ["A.2", "step 6"], "A `proof_digests` element is a number.", "step6.claim-type", (b) => { b.standing = [standingProof(1)]; b.claimOverride = { value: [sha256b64u(proofString(standingProof(1))), 7] }; });
bad("proofs-claim-standard-base64-digest", ["A.2", "step 6"], "A `proof_digests` digest of 43 characters uses `+` and `/`, the standard base64 alphabet.", "step6.claim-type", (b) => { b.claimOverride = { value: [`${"+/".repeat(21)}A`] }; });

// ───────────────────────── step 7: commit ─────────────────────────

bad("replay-same-bundle", ["step 7"], "The same bundle a second time.", "step7.replay-or-nonce", () => {}, [() => {}]);
bad("replay-same-jti-other-content", ["step 7"], "A second act from the same agent with the same `jti` and other content.", "step7.replay-or-nonce", (b) => { b.actPayload["request"] = { action: "translate" }; }, [() => {}]);
bad("replay-group-act-same-member", ["step 7", "N16"], "A group act delivered twice to the same member. The replay key uses the member's own identifier, never the group's.", "step7.replay-or-nonce", (b) => { b.relyingParty = { agentId: RP_AGENT, groupIds: [GROUP] }; b.actPayload["aud"] = GROUP; }, [(b) => { b.relyingParty = { agentId: RP_AGENT, groupIds: [GROUP] }; b.actPayload["aud"] = GROUP; }]);
bad("nonce-consumed", ["step 7"], "A second act, with a new `jti`, carries a nonce already consumed.", "step5.nonce", (b) => { b.policy = { requireNonce: true }; b.issuedNonces = ["SYNTHETIC-nonce-1"]; b.actPayload[NAMES.nonceClaim] = "SYNTHETIC-nonce-1"; b.actPayload["jti"] = "SYNTHETIC-second"; }, [(b) => { b.policy = { requireNonce: true }; b.issuedNonces = ["SYNTHETIC-nonce-1"]; b.actPayload[NAMES.nonceClaim] = "SYNTHETIC-nonce-1"; }]);

// ───────────── Private key members, lengths, times, numbers ─────────────

// A.3: each label of the provider's host has 1 to 63 characters, and the host at most 253.
const LABEL_63 = "a".repeat(63);
const HOST_253 = `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(61)}`;
ok("valid-iss-label-63-characters", ["A.3"], "A label of the provider's host has 63 characters: the longest allowed.", (b) => { setProvider(b, `${LABEL_63}.example`); });
ok("valid-iss-host-253-characters", ["A.3"], "The provider's host has 253 characters, in labels of 63, 63, 63 and 61: the longest allowed.", (b) => { setProvider(b, HOST_253); });
bad("token-iss-host-label-64-characters", ["A.3"], "A label of the provider's host has 64 characters. The agent identifier and the pinned keys use the same host, so only this rule fails.", "step2.iss", (b) => { setProvider(b, `${LABEL_63}a.example`); });
bad("token-iss-host-254-characters", ["A.3"], "The provider's host has 254 characters, in labels of 63, 63, 63 and 62: no label is too long, the host is.", "step2.iss", (b) => { setProvider(b, `${HOST_253}d`); });

// Step 5 and A.3: `iat` < `exp`. Each case keeps `iat` inside the skew and `exp` after now, so that only this fails.
bad("act-exp-equals-iat", ["step 5"], "The act's `exp` equals its `iat`, 30 seconds after now: inside the skew, not yet expired, and of no lifetime.", "step5.exp-not-after-iat", (b) => { b.actPayload["iat"] = NOW + 30; b.actPayload["exp"] = NOW + 30; });
bad("act-exp-before-iat", ["step 5"], "The act's `exp` is 40 seconds before its `iat`: `iat` is 50 seconds after now, inside the skew, and `exp` 10 seconds after now.", "step5.exp-not-after-iat", (b) => { b.actPayload["iat"] = NOW + 50; b.actPayload["exp"] = NOW + 10; });
ok("valid-act-exp-one-second-after-iat", ["step 5"], "The act's `exp` is one second after its `iat`: the shortest whole-second lifetime.", (b) => { b.actPayload["iat"] = NOW + 30; b.actPayload["exp"] = NOW + 31; });
bad("token-exp-equals-iat", ["A.3"], "The token's `exp` equals its `iat`, 30 seconds after now. Stricter than the pinned AAuth draft, which makes `iat` no validity check.", "step2.exp-not-after-iat", (b) => { b.tokenPayload["iat"] = NOW + 30; b.tokenPayload["exp"] = NOW + 30; });
bad("token-exp-before-iat", ["A.3"], "The token's `exp` is 40 seconds before its `iat`: `iat` is 50 seconds after now, inside the skew, and `exp` 10 seconds after now.", "step2.exp-not-after-iat", (b) => { b.tokenPayload["iat"] = NOW + 50; b.tokenPayload["exp"] = NOW + 10; });
ok("valid-token-exp-one-second-after-iat", ["A.3"], "The token's `exp` is one second after its `iat`.", (b) => { b.tokenPayload["iat"] = NOW + 30; b.tokenPayload["exp"] = NOW + 31; });

// A.3: the provider's key that the token selects has no member named `d` or `priv`, whatever its `kty`.
// The private members below are those of SYNTHETIC keys whose labels are published in this file.
bad("token-provider-key-has-d", ["A.3"], "The provider's key that the token selects carries a member `d`. The token's signature is correct; the token is refused, and the one refresh is not spent.", "step2.token-key-private", (b) => { b.pins = { [OPERATOR]: [{ ...K.providerEd.jwk, kid: KID, d: b64u(K.providerEd.secret) }] }; });
bad("token-provider-key-has-priv", ["A.3"], "An Ed25519 provider key carries a member `priv`, the name `AKP` keys use. Both names are refused on a key of any type.", "step2.token-key-private", (b) => { b.pins = { [OPERATOR]: [{ ...K.providerEd.jwk, kid: KID, priv: b64u(K.providerEd.secret) }] }; });
bad("ml-dsa-provider-key-has-priv", ["A.3", "Appendix B ML-DSA"], "An ML-DSA-44 provider key carries its private member `priv` (the 32-byte seed).", "step2.token-key-private", (b) => { providerMlDsa(b); b.pins = { [OPERATOR]: [{ ...K.providerMl44.jwk, kid: KID, priv: b64u(K.providerMl44.secret) }] }; });
bad("ml-dsa-provider-key-has-d", ["A.3", "Appendix B ML-DSA"], "An ML-DSA-44 provider key carries a member `d`, the name other key types use.", "step2.token-key-private", (b) => { providerMlDsa(b); b.pins = { [OPERATOR]: [{ ...K.providerMl44.jwk, kid: KID, d: b64u(K.providerMl44.secret) }] }; });
ok("valid-unselected-provider-key-has-d", ["A.3", "L:2371"], "Another key of the provider, which the token does not select, carries a member `d`. Only the selected key is looked at.", (b) => { b.pins = { [OPERATOR]: [{ ...K.providerEd.jwk, kid: KID }, { ...K.otherProvider.jwk, kid: "SYNTHETIC-op-key-other", d: b64u(K.otherProvider.secret) }] }; });

// A.2: a JSON number at any depth in the bundle object, or in an act or agent-token header or payload,
// application claims included, whose value converts to an infinity makes the bundle invalid. Each number is
// written as text, because a JSON writer cannot produce it; every signature is correct.
const withMember = (json: string, member: string): string => `${json.slice(0, -1)},${member}}`;
bad("act-claim-number-out-of-range", ["A.2"], "An application claim inside the act's `request` object is `1e400`, which converts to infinity.", "step1.act-jws", (b) => { b.rawActPayloadJson = JSON.stringify(b.actPayload).replace('"request":{', '"request":{"SYNTHETIC-size":1e400,'); });
bad("act-claim-negative-number-out-of-range", ["A.2"], "An application claim of the act holds `-1e400` two lists deep: negative infinity, at depth.", "step1.act-jws", (b) => { b.rawActPayloadJson = withMember(JSON.stringify(b.actPayload), '"SYNTHETIC-list":[1,[-1e400]]'); });
bad("act-claim-just-over-the-largest-double", ["A.2"], "An application claim is `1.7976931348623159e308`: above the halfway point past the largest double, so it rounds to infinity.", "step1.act-jws", (b) => { b.rawActPayloadJson = withMember(JSON.stringify(b.actPayload), '"SYNTHETIC-big":1.7976931348623159e308'); });
bad("act-header-number-out-of-range", ["A.2"], "A member of the act's header that nobody understands is `1e400`.", "step1.act-jws", (b) => { b.rawActHeaderJson = withMember(JSON.stringify(b.actHeader), '"SYNTHETIC-h":1e400'); });
bad("token-claim-number-out-of-range", ["A.2", "A.3"], "A claim of the agent token that nobody understands is `1e400`; the provider's signature is correct.", "step1.token-jws", (b) => { b.rawTokenPayloadJson = withMember(JSON.stringify(b.tokenPayload), '"SYNTHETIC-quota":{"max":1e400}'); });
bad("token-header-number-out-of-range", ["A.2", "A.3"], "A member of the agent token's header that nobody understands is `1e400`; the provider's signature is correct.", "step1.token-jws", (b) => { b.rawToken = signCompactRaw(b.tokenSigner, raw(withMember(JSON.stringify(b.tokenHeader), '"SYNTHETIC-h":1e400')), raw(JSON.stringify(b.tokenPayload))); });
bad("bundle-number-out-of-range", ["A.2"], "A member of the bundle object that nobody understands holds `1e400` inside an object and a list. Unknown members are ignored, but the bundle must still be readable.", "step1.bundle-json", (b) => { b.bundleTransform = (text) => withMember(text, '"SYNTHETIC-extra":{"n":[1e400]}'); });
ok("valid-claim-rounds-to-the-largest-double", ["A.2"], "An application claim is `1.7976931348623158e308`, which rounds to the largest double and not to infinity.", (b) => { b.rawActPayloadJson = withMember(JSON.stringify(b.actPayload), '"SYNTHETIC-big":1.7976931348623158e308'); });
ok("valid-claim-rounds-to-zero", ["A.2"], "An application claim is `1e-400`, which rounds to zero. Only a number that converts to an infinity is refused.", (b) => { b.rawActPayloadJson = withMember(JSON.stringify(b.actPayload), '"SYNTHETIC-small":1e-400'); });
ok("valid-claim-integer-a-double-cannot-hold-exactly", ["A.2"], "An application claim is `9007199254740993`, an integer no double holds exactly. It does not convert to an infinity, so the rule does not refuse it; what an application reads from it is its own matter.", (b) => { b.rawActPayloadJson = withMember(JSON.stringify(b.actPayload), '"SYNTHETIC-count":9007199254740993'); });
ok("proof-number-out-of-range-is-skipped", ["A.2", "step 8"], "A proof whose own payload holds `1e400`. To step 1 a proof is a string, and what it contains is a matter for its own format; this proof does not count, and the act is the provider's alone.", (b) => { b.extraProofs = () => [signCompactRaw(K.user1, raw(JSON.stringify({ alg: K.user1.alg, typ: PROOF_TYP })), raw(withMember(JSON.stringify(standingProof(1).payload), '"SYNTHETIC-n":1e400')))]; });

// Section 4, input: a relying party that runs its own agent on its own site gives that site's origin as one
// of its identifiers, and accepts an act addressed to it.
ok("valid-aud-own-origin-of-a-self-hosted-agent", ["section 4 input", "section 3 To"], "The relying party runs its own agent on its own site and alone answers for that origin. An act addressed to the origin is accepted; the replay key uses its agent identifier.", (b) => { b.relyingParty = { agentId: "aauth:Zk3pW8nKd3AQm7tX2vR9cL@self-hosted.example", origin: "https://self-hosted.example" }; b.actPayload["aud"] = "https://self-hosted.example"; });

// ───────────── Token claims, encodings, keys compared as bytes ─────────────

const B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
/**
 * The same bytes, written with an unused last bit set (`QR` for `QQ`): the next character of the alphabet in
 * the last place. Only for a string whose length leaves 2 or 3 when divided by 4, and whose encoding is the
 * canonical one, so that its unused bits are zero to begin with.
 */
export const respell = (s: string): string => {
  if (s.length % 4 !== 2 && s.length % 4 !== 3) throw new Error("this string has no unused bits");
  const out = s.slice(0, -1) + B64URL[B64URL.indexOf(s.at(-1)!) + 1]!;
  if (!Buffer.from(out, "base64url").equals(Buffer.from(s, "base64url"))) throw new Error("respelling changed the bytes");
  return out;
};
/** JSON text of `obj`, with one unknown member added and sized so that its base64url has unused bits. */
const padded = (obj: Obj): string => {
  for (let n = 1; n <= 3; n++) {
    const text = JSON.stringify({ ...obj, "SYNTHETIC-pad": "x".repeat(n) });
    if (Buffer.byteLength(text, "utf8") % 3 !== 0) return text;
  }
  throw new Error("unreachable");
};
/** A compact JWS with its signature segment respelled. */
const respellSignature = (jws: string): string => { const [h, p, sig] = jws.split(".") as [string, string, string]; return `${h}.${p}.${respell(sig)}`; };
const baseToken = (): string => { const b = base(); return signCompact(b.tokenSigner, b.tokenHeader, b.tokenPayload); };

// A.3 and step 5: the token's `nbf` is checked; the act's is not.
ok("valid-token-nbf-in-the-past", ["A.3"], "The agent token carries an `nbf` in the past.", (b) => { b.tokenPayload["nbf"] = 1796000000; });
ok("valid-token-nbf-at-now-plus-skew", ["A.3"], "The token's `nbf` is 60 s ahead of the clock: exactly the default skew.", (b) => { b.tokenPayload["nbf"] = NOW + 60; });
bad("token-nbf-beyond-skew", ["A.3"], "The token's `nbf` is 61 s ahead: one second beyond the default skew. The provider's signature is correct.", "step2.nbf", (b) => { b.tokenPayload["nbf"] = NOW + 61; });
bad("token-nbf-is-string", ["A.3"], "The token's `nbf` is a string.", "step2.nbf-type", (b) => { b.tokenPayload["nbf"] = "1796000000"; });
bad("token-nbf-is-true", ["A.3"], "The token's `nbf` is `true`.", "step2.nbf-type", (b) => { b.tokenPayload["nbf"] = true; });
bad("token-nbf-is-null", ["A.3"], "The token's `nbf` is `null`: present, and not a number.", "step2.nbf-type", (b) => { b.tokenPayload["nbf"] = null; });
ok("valid-act-nbf-ahead-is-not-checked", ["step 5"], "The act carries an `nbf` an hour ahead. An act's `nbf` is an application claim and is not checked.", (b) => { b.actPayload["nbf"] = NOW + 3600; });

// A.3: the token's `aud`; no other claim of the token is read.
ok("valid-token-without-jti", ["A.3"], "The agent token has no `jti`. No claim of the token is read beyond those A.3 names.", (b) => { delete b.tokenPayload["jti"]; });
ok("valid-token-jti-is-number", ["A.3"], "The token's `jti` is a number; it is not read.", (b) => { b.tokenPayload["jti"] = 7; });
ok("valid-token-ps-is-number", ["A.3"], "The token carries a `ps` that is a number; it is not read.", (b) => { b.tokenPayload["ps"] = 7; });
bad("token-aud-other-party", ["A.3"], "The token carries an `aud` that names another party.", "step2.aud", (b) => { b.tokenPayload["aud"] = "https://other.example"; });
ok("valid-token-aud-recipient", ["A.3"], "The token's `aud` is the relying party's origin.", (b) => { b.tokenPayload["aud"] = RP_ORIGIN; });
ok("valid-token-aud-array-with-recipient", ["A.3"], "The token's `aud` is an array of strings, one of which is the relying party's origin.", (b) => { b.tokenPayload["aud"] = ["https://other.example", RP_ORIGIN]; });
bad("token-aud-array-without-recipient", ["A.3"], "The token's `aud` is an array of strings, none of which is an identifier of the relying party.", "step2.aud", (b) => { b.tokenPayload["aud"] = ["https://other.example", "https://third.example"]; });
bad("token-aud-empty-array", ["A.3"], "The token's `aud` is an empty array.", "step2.aud", (b) => { b.tokenPayload["aud"] = []; });
bad("token-aud-is-number", ["A.3"], "The token's `aud` is a number.", "step2.aud-type", (b) => { b.tokenPayload["aud"] = 7; });
bad("token-aud-is-null", ["A.3"], "The token's `aud` is `null`: present, and neither a string nor an array of strings.", "step2.aud-type", (b) => { b.tokenPayload["aud"] = null; });
bad("token-aud-array-with-a-number", ["A.3"], "The token's `aud` is an array that holds the relying party's origin and a number: not an array of strings.", "step2.aud-type", (b) => { b.tokenPayload["aud"] = [RP_ORIGIN, 7]; });
ok("valid-token-aud-group", ["A.3", "N16"], "The token's `aud` is a group identifier the relying party is a member of. The relying party's own identifiers are the same for a token's `aud` as for an act's, group identifiers included.", (b) => { b.relyingParty = { agentId: RP_AGENT, groupIds: [GROUP] }; b.actPayload["aud"] = RP_AGENT; b.tokenPayload["aud"] = GROUP; });

// A.2: a base64url value is the one unpadded encoding of its bytes.
bad("act-signature-unused-bits", ["A.2"], "The act's signature segment is written with an unused last bit set. It decodes to the same 64 bytes, which are a correct signature.", "step1.act-jws", (b) => { b.actTransform = respellSignature; });
bad("token-signature-unused-bits", ["A.2"], "The same, in the agent token's signature segment.", "step1.token-jws", (b) => { b.rawToken = respellSignature(baseToken()); });
bad("act-header-segment-unused-bits", ["A.2"], "The act's header segment is written with an unused last bit set, and the act is signed over the segment as written, so the signature is correct.", "step1.act-jws", (b) => { b.actTransform = (act) => { const p = act.split(".")[1]!; return signCompactRaw(K.agentEd, respell(raw(padded(b.actHeader))), p); }; });
bad("act-payload-segment-unused-bits", ["A.2"], "The same, in the act's payload segment.", "step1.act-jws", (b) => { b.actTransform = (act) => { const h = act.split(".")[0]!; return signCompactRaw(K.agentEd, h, respell(raw(padded(b.actPayload)))); }; });
bad("act-signature-five-characters", ["A.2"], "The act's signature segment is five characters: a length that no bytes encode to.", "step1.act-jws", (b) => { b.actTransform = (act) => `${act.split(".").slice(0, 2).join(".")}.AAAAA`; });
bad("token-cnf-x-unused-bits", ["A.2", "Appendix B Ed25519"], "`cnf.jwk.x` is written with an unused last bit set. It decodes to the agent's key; the provider signed the token as written.", "step2.cnf-key", (b) => { cnfJwk(b)["x"] = respell(K.agentEd.jwk["x"]!); });
ok("valid-cnf-ed25519-stray-y-not-base64url", ["A.2", "Appendix B Ed25519"], "An Ed25519 `cnf.jwk` carries a member `y` that is not base64url. The Ed25519 row reads `x` only, so `y` is not read.", (b) => { cnfJwk(b)["y"] = "not base64url!"; });
bad("token-cnf-es256-y-unused-bits", ["A.2", "Appendix B ES256"], "An ES256 `cnf.jwk` whose `y` is written with an unused last bit set.", "step2.cnf-key", (b) => { swapAlgEs256(b); cnfJwk(b)["y"] = respell(K.agentEc.jwk["y"]!); });
bad("ml-dsa-cnf-pub-unused-bits", ["A.2", "Appendix B ML-DSA"], "An ML-DSA-44 `cnf.jwk` whose `pub` is written with unused last bits set.", "step2.cnf-key", (b) => { actMlDsa(K.agentMl44)(b); cnfJwk(b)["pub"] = respell(K.agentMl44.jwk["pub"]!); });
bad("proofs-claim-digest-unused-bits", ["A.2", "step 6"], "A `proof_digests` digest is written with an unused last bit set. The proof it would name is in the bundle.", "step6.claim-type", (b) => { b.standing = [standingProof(1)]; b.claimOverride = { value: [respell(sha256b64u(proofString(standingProof(1))))] }; });

// N16: the form of a group identifier. Each string is configured as a group the
// relying party is a member of, and the act is addressed to it.
const groupCase = (g: string): Mut => (b) => { b.relyingParty = { agentId: RP_AGENT, groupIds: [g] }; b.actPayload["aud"] = g; };
const groupOk = (id: string, about: string, g: string): void => ok(id, ["N16"], about, groupCase(g));
const groupBad = (id: string, about: string, g: string): void => bad(id, ["N16"], about, "step5.aud", groupCase(g));
groupOk("valid-group-path-every-allowed-character", "A group identifier whose path uses a letter of each case, a digit and each of `-`, `.`, `_`, `~`, `/`.", "https://chat.example/Az09-._~/g");
groupOk("valid-group-path-one-character", "A group identifier whose path is `/` and one character: the shortest.", "https://chat.example/g");
groupOk("valid-group-path-trailing-slash", "A group identifier that ends in `/`. By the letter of N16 an empty segment is allowed.", "https://chat.example/groups/");
groupOk("valid-group-path-double-slash", "A group identifier whose path is `//`. By the letter of N16 this is a path that begins with `/` and has one further character from the set.", "https://chat.example//");
groupOk("valid-group-path-dots-inside-a-segment", "Segments `...` and `a..b` are not `.` or `..`.", "https://chat.example/.../a..b");
groupBad("group-path-dot-dot-segment", "The path is `/..`.", "https://chat.example/..");
groupBad("group-path-dot-dot-inside", "The path holds a `..` segment.", "https://chat.example/a/../");
groupBad("group-path-dot-segment", "The path holds a `.` segment.", "https://chat.example/./g");
groupBad("group-path-backslash", "A backslash where the path would begin. A URL parser reads it as `/`; the string is never parsed.", "https://chat.example\\g");
groupBad("group-path-space", "The path holds a space.", "https://chat.example/a b");
groupBad("group-path-percent-encoded", "The path holds percent-encoded characters.", "https://chat.example/%2e%2e");
groupBad("group-path-non-ascii", "The path holds a character outside ASCII.", "https://chat.example/é");
groupBad("group-path-other-character", "The path holds `;`, which is outside the set.", "https://chat.example/a;b");
groupBad("group-host-uppercase", "The host has uppercase letters. The identifier is never normalised.", "https://CHAT.example/g");
groupBad("group-scheme-uppercase", "The scheme is written `HTTPS`.", "HTTPS://chat.example/g");
groupBad("group-host-with-port", "The host is followed by a port.", "https://chat.example:8443/g");
groupBad("group-host-with-port-443", "The host is followed by the default port.", "https://chat.example:443/g");
groupBad("group-host-ipv6", "The host is an IPv6 address.", "https://[2001:db8::1]/g");
groupBad("group-host-ipv4", "The host is an IPv4 address.", "https://192.0.2.1/g");
groupBad("group-host-one-label", "The host has one label.", "https://localhost/g");
groupBad("group-empty-query", "An empty query.", "https://chat.example/g?");
groupBad("group-empty-fragment", "An empty fragment.", "https://chat.example/g#");

// A.2: times are compared as binary64 numbers.
ok("valid-exp-rounds-to-the-limit", ["A.2", "step 5"], "`exp` is written `1797000300.0000001` and `iat` is 1797000000. As a binary64 number that `exp` is 1797000300 exactly, so `exp - iat` is the default maximum of 300 s. In exact decimal arithmetic it would be beyond it.", (b) => { b.rawActPayloadJson = JSON.stringify(b.actPayload).replace('"exp":1797000300', '"exp":1797000300.0000001'); });
bad("act-exp-a-millisecond-over-the-limit", ["A.2", "step 5"], "`exp` is written `1797000300.001`: `exp - iat` is beyond the default maximum.", "step5.lifetime", (b) => { b.actPayload["exp"] = 1797000300.001; });
bad("act-iat-is-true", ["section 3", "step 5"], "`iat` is `true`.", "step5.times", (b) => { b.actPayload["iat"] = true; });

// A.2: no duplicate names at any depth, compared after unescaping; no byte order mark.
bad("act-payload-duplicate-name-at-depth-2", ["A.2"], "An object inside the act's payload has one name twice; the signature is correct.", "step1.act-jws", (b) => { b.rawActPayloadJson = withMember(JSON.stringify(b.actPayload), '"SYNTHETIC-inner":{"a":1,"a":2}'); });
bad("act-payload-duplicate-name-at-depth-2-escaped", ["A.2"], "The same, with the second name written with an escape.", "step1.act-jws", (b) => { b.rawActPayloadJson = withMember(JSON.stringify(b.actPayload), '"SYNTHETIC-inner":{"a":1,"\\u0061":2}'); });
bad("bundle-byte-order-mark", ["A.2"], "A byte order mark before the bundle.", "step1.bundle-json", (b) => { b.bundleTransform = (t) => `\ufeff${t}`; });
bad("act-payload-byte-order-mark", ["A.2"], "A byte order mark at the start of the act's payload; the signature is correct.", "step1.act-jws", (b) => { b.rawActPayloadJson = `\ufeff${JSON.stringify(b.actPayload)}`; });
bad("act-header-byte-order-mark", ["A.2"], "A byte order mark at the start of the act's header; the signature is correct.", "step1.act-jws", (b) => { b.rawActHeaderJson = `\ufeff${JSON.stringify(b.actHeader)}`; });
bad("token-payload-byte-order-mark", ["A.2"], "A byte order mark at the start of the token's payload; the provider's signature is correct.", "step1.token-jws", (b) => { b.rawTokenPayloadJson = `\ufeff${JSON.stringify(b.tokenPayload)}`; });

// A.2: a header member that no rule names is ignored; a header containing `b64` is invalid.
ok("valid-token-header-jwk-ignored", ["A.2", "N8"], "The token's header carries a `jwk` (another key). It is ignored: the token is checked under the provider's key and no other.", (b) => { b.tokenHeader = { ...b.tokenHeader, jwk: { ...K.otherProvider.jwk } }; });
ok("valid-token-header-jku-ignored", ["A.2", "N8"], "The token's header carries a `jku`. It is ignored and never fetched.", (b) => { b.tokenHeader = { ...b.tokenHeader, jku: "https://keys.example/SYNTHETIC.json" }; });
ok("valid-act-header-x5t-ignored", ["A.2"], "The act's header carries an `x5t`.", (b) => { b.actHeader = { ...b.actHeader, x5t: "SYNTHETIC" }; });
ok("valid-act-header-x5t-s256-ignored", ["A.2"], "The act's header carries an `x5t#S256`.", (b) => { b.actHeader = { ...b.actHeader, "x5t#S256": "SYNTHETIC" }; });
ok("valid-act-header-unknown-member-ignored", ["A.2"], "The act's header carries a member nobody understands.", (b) => { b.actHeader = { ...b.actHeader, "SYNTHETIC-member": { any: ["thing", 1] } }; });
bad("act-header-b64-false", ["A.2"], "The act's header carries `b64: false` and no `crit`.", "step1.act-header", (b) => { b.actHeader = { ...b.actHeader, b64: false }; });
bad("act-header-b64-true", ["A.2"], "The act's header carries `b64: true`. A header containing `b64` is invalid, whatever its value.", "step1.act-header", (b) => { b.actHeader = { ...b.actHeader, b64: true }; });
bad("token-header-b64-false", ["A.2", "A.3"], "The token's header carries `b64: false`; the provider's signature is correct.", "step2.token-header", (b) => { b.tokenHeader = { ...b.tokenHeader, b64: false }; });

// A.3: no other member of either key is read.
ok("valid-provider-key-use-enc", ["A.3"], "The provider's key that the token selects carries `use: enc`. No member of the key beyond its row's is read.", (b) => { b.pins = { [OPERATOR]: [{ ...K.providerEd.jwk, kid: KID, use: "enc" }] }; });
ok("valid-provider-key-key-ops", ["A.3"], "The selected provider key carries `key_ops` without `verify`.", (b) => { b.pins = { [OPERATOR]: [{ ...K.providerEd.jwk, kid: KID, key_ops: ["encrypt"] }] }; });
ok("valid-cnf-jwk-use-enc", ["A.3"], "`cnf.jwk` carries `use: enc`.", (b) => { cnfJwk(b)["use"] = "enc"; });
ok("valid-cnf-jwk-kid", ["A.3"], "`cnf.jwk` carries a `kid`.", (b) => { cnfJwk(b)["kid"] = "SYNTHETIC-agent-key"; });

// Section 4, defaults: the bounds of A.2. No policy is set in any of these.
const arrays = (n: number): string => `${"[".repeat(n)}7${"]".repeat(n)}`;
const fillTo = (bytes: number) => (t: string): string => {
  const member = ',"SYNTHETIC-fill":""';
  return `${t.slice(0, -1)},"SYNTHETIC-fill":"${"x".repeat(bytes - Buffer.byteLength(t, "utf8") - member.length)}"}`;
};
ok("valid-payload-value-at-level-32", ["A.2", "defaults"], "An application claim of the act holds a number inside 31 arrays. The payload is level 0, so the number is at level 32: the deepest the default allows.", (b) => { b.rawActPayloadJson = withMember(JSON.stringify(b.actPayload), `"SYNTHETIC-deep":${arrays(31)}`); });
bad("act-payload-value-at-level-33", ["A.2", "defaults"], "The same number inside 32 arrays: level 33. The signature is correct.", "step1.act-jws", (b) => { b.rawActPayloadJson = withMember(JSON.stringify(b.actPayload), `"SYNTHETIC-deep":${arrays(32)}`); });
ok("valid-32-proofs", ["A.2", "defaults"], "The bundle holds 32 proof strings, the most the default allows. None is in a format the relying party verifies, so none counts.", (b) => { b.extraProofs = () => Array.from({ length: 32 }, (_, i) => `SYNTHETIC-not-a-proof-${i}`); });
bad("bundle-33-proofs", ["A.2", "defaults"], "The bundle holds 33 proof strings.", "step1.too-many-proofs", (b) => { b.extraProofs = () => Array.from({ length: 33 }, (_, i) => `SYNTHETIC-not-a-proof-${i}`); });
ok("valid-bundle-262144-bytes", ["A.2", "defaults"], "The bundle is exactly 262144 bytes, the default bound: an unknown member holds the filling.", (b) => { b.bundleTransform = fillTo(262144); });
bad("bundle-262145-bytes", ["A.2", "defaults"], "The bundle is 262145 bytes: one beyond the default bound.", "step1.bundle-too-large", (b) => { b.bundleTransform = fillTo(262145); });

// N6: a provider pinned with an empty list.
bad("provider-pinned-with-empty-list", ["N9", "section 4 defaults"], "The relying party has pinned the provider with an empty list. It has no keys: the act is invalid before any fetch.", "step2.pinned-no-keys", (b) => { b.pins = { [OPERATOR]: [] }; });

// Step 8: `provider` in the record is the decoded string.
ok("valid-token-iss-escaped-solidus", ["step 8"], "The token's `iss` is written `https:\\/\\/operator.example`. The record's `provider` is the decoded string.", (b) => { b.rawTokenPayloadJson = JSON.stringify(b.tokenPayload).replace('"iss":"https://operator.example"', '"iss":"https:\\/\\/operator.example"'); });
ok("valid-token-iss-unicode-escape", ["step 8"], "The token's `iss` is written with `\\u006f` for the first `o` of the host.", (b) => { b.rawTokenPayloadJson = JSON.stringify(b.tokenPayload).replace('"iss":"https://operator.example"', '"iss":"https://\\u006fperator.example"'); });

// Step 5: the act's times are not compared with the token's.
ok("valid-act-starts-before-its-token", ["step 5"], "The act's `iat` is before the token's `iat`. Both are in date.", (b) => { b.tokenPayload["iat"] = NOW - 10; });
ok("valid-act-ends-after-its-token", ["step 5"], "The act's `exp` is after the token's `exp`. Both are in date.", (b) => { b.tokenPayload["exp"] = NOW + 50; });

// N10: a proof's start may be ahead by the skew; its end has no skew, and a proof with no end is not in date.
ok("proof-start-at-now-plus-skew-counts", ["N10"], "A standing proof whose start is 60 s ahead of the clock: exactly the default skew. It counts.", (b) => { b.standing = [standingProof(1, { nbf: NOW + 60 })]; }, [{ id: USER1, basis: ["standing"] }]);
ok("proof-ended-within-the-skew-is-skipped", ["N10"], "A standing proof that ended 30 s ago. The skew does not extend an end.", (b) => { b.standing = [standingProof(1, { exp: NOW - 30 })]; });
ok("proof-without-an-end-is-skipped", ["N10"], "A standing proof that carries no end. A proof with no end is not in date; the act stays valid, provider alone.", (b) => { const { exp: _e, ...rest } = standingProof(1).payload; b.standing = [{ key: K.user1, payload: rest }]; });

// N11: a key that a proof names is compared with the act key as decoded bytes with their parameter set.
const namingKey = (jwk: Obj, withAgent = false): Mut => (b) => { const { agent, ...rest } = standingProof(1).payload; b.standing = [{ key: K.user1, payload: { ...rest, ...(withAgent ? { agent } : {}), agent_key: jwk } }]; };
const ACT_KEY = K.agentEd.jwk as Record<string, string>;
ok("proof-names-act-key-written-otherwise", ["N10", "N11"], "The proof names the act key with its members in another order, without `alg` and with a `kid`. Keys are compared as decoded bytes with their parameter set, never as JWK text, so it names the act key.", namingKey({ x: ACT_KEY["x"]!, kid: "SYNTHETIC-other-name", crv: "Ed25519", kty: "OKP" }), [{ id: USER1, basis: ["standing"] }]);
ok("proof-names-key-x-unused-bits-is-skipped", ["N10", "N11", "A.2"], "The proof names a key whose `x` decodes to the act key's bytes but is written with an unused last bit set, and no identifier. A named key that cannot be decoded names no key.", namingKey({ ...ACT_KEY, x: respell(ACT_KEY["x"]!) }));
ok("proof-names-key-x-31-bytes-is-skipped", ["N10", "N11"], "The proof names a key of the act key's type whose `x` is 31 bytes, and no identifier. It cannot be decoded and names no key.", namingKey({ ...ACT_KEY, x: b64u(Buffer.from(ACT_KEY["x"]!, "base64url").subarray(0, 31)) }));
ok("proof-names-undecodable-key-and-the-agent-identifier", ["N10", "N11"], "The proof names a key that cannot be decoded and also this agent's identifier. The named key names no key; the proof counts by naming the agent identifier.", namingKey({ ...ACT_KEY, x: respell(ACT_KEY["x"]!) }, true), [{ id: USER1, basis: ["standing"] }]);

// A.2: digests are compared as strings.
ok("approval-act-digest-unused-bits-is-skipped", ["A.2", "N12"], "An approval names this act's digest written with an unused last bit set. It decodes to the digest's bytes; digests are compared as strings, so the approval does not count.", (b) => { b.approvals = [approvalProof(1, { act_digest: respell(render(base()).actDigest) })]; b.proofState.tied = [USER1]; });

// A.2: the sums and differences of the time checks are binary64 numbers too.
const TWO_53 = 2 ** 53;
ok("valid-iat-against-a-sum-that-rounds", ["A.2", "step 5"], "The clock reads 9007199254740991 (2^53 - 1), the policy's skew is 4 s and the act's `iat` is 9007199254740996 (2^53 + 4). As a binary64 number now + skew is 9007199254740996, so `iat` is not beyond it. In exact arithmetic the sum would be 9007199254740995 and the act too early.", (b) => { b.now = TWO_53 - 1; b.policy = { skewSeconds: 4 }; b.tokenPayload["iat"] = TWO_53 - 1000; b.tokenPayload["exp"] = TWO_53 + 1000; b.actPayload["iat"] = TWO_53 + 4; b.actPayload["exp"] = TWO_53 + 300; });

// ───────────────────────── the ascription claim (N17) ─────────────────────────

const claim = (b: Build): Obj => b.actPayload["ascription"] as Obj;
bad("ascription-claim-absent", ["N17", "A.2"], "The act has no `ascription` claim. Nothing is guessed from the agent identifier.", "step1.ascription-claim", (b) => { delete b.actPayload["ascription"]; });
bad("ascription-claim-a-string", ["N17"], "`ascription` is the bare domain as a string, not an object.", "step1.ascription-claim", (b) => { b.actPayload["ascription"] = DOMAIN; });
bad("ascription-claim-third-member", ["N17"], "`ascription` has a third member. It has exactly the two members `domain` and `type`.", "step1.ascription-claim", (b) => { claim(b)["provider"] = DOMAIN; });
bad("ascription-claim-no-type", ["N17"], "`ascription` has `domain` and no `type`.", "step1.ascription-claim", (b) => { delete claim(b)["type"]; });
bad("ascription-claim-type-and-a-stranger", ["N17"], "`ascription` has two members, `type` and one that is not `domain`.", "step1.ascription-claim", (b) => { delete claim(b)["domain"]; claim(b)["host"] = DOMAIN; });
bad("ascription-domain-not-a-string", ["N17"], "`ascription.domain` is a number.", "step1.ascription-claim", (b) => { claim(b)["domain"] = 7; });
bad("ascription-type-not-a-string", ["N17"], "`ascription.type` is an array.", "step1.ascription-claim", (b) => { claim(b)["type"] = [TYPE]; });
for (const [id, domain, why] of [
  ["uppercase", "Operator.example", "an uppercase letter"],
  ["one-label", "operator", "one label"],
  ["with-port", "operator.example:443", "a port"],
  ["with-scheme", OPERATOR, "a scheme before the host"],
  ["trailing-dot", "operator.example.", "a trailing dot"],
  ["with-path", "operator.example/a", "a path"],
] as const) {
  bad(`ascription-domain-${id}`, ["N17", "A.3"], `\`ascription.domain\` is \`${domain}\`: ${why}. The mark and the ascription pin hold the same string, so only this rule fails.`, "step1.ascription-domain", (b) => { claim(b)["domain"] = domain; b.tokenPayload[NAMES.markClaim] = domain; });
}
bad("ascription-type-unknown", ["N17", "A.5"], "`ascription.type` is a type name that is not in A.5. No other type is tried.", "step1.ascription-type", (b) => { claim(b)["type"] = "made-up-type-1"; b.ascriptionPins = { [DOMAIN]: [{ provider: DOMAIN, type: "made-up-type-1" }] }; });
bad("ascription-type-other-case", ["N17"], "`ascription.type` differs from the type name in letter case.", "step1.ascription-type", (b) => { claim(b)["type"] = TYPE.toUpperCase(); });

// ───────────────────────── the mark (N18) ─────────────────────────

bad("mark-absent", ["N18"], "The provider's word has no mark: the provider did not say that this agent may sign acts.", "step2.mark-missing", (b) => { delete b.tokenPayload[NAMES.markClaim]; });
bad("mark-names-another-domain", ["N18"], "The mark names another domain than the act's `ascription.domain`.", "step2.mark", (b) => { b.tokenPayload[NAMES.markClaim] = "firm.example"; });
bad("mark-true", ["N18"], "The mark is the JSON value `true`. The mark is a string that byte-equals the ascription domain.", "step2.mark", (b) => { b.tokenPayload[NAMES.markClaim] = true; });
bad("mark-null", ["N18"], "The mark is `null`: present, and not the ascription domain.", "step2.mark", (b) => { b.tokenPayload[NAMES.markClaim] = null; });
bad("mark-an-array-with-the-domain", ["N18"], "The mark is an array that holds the ascription domain.", "step2.mark", (b) => { b.tokenPayload[NAMES.markClaim] = [DOMAIN]; });
bad("mark-other-letter-case", ["N18"], "The mark is the ascription domain with one uppercase letter; it is compared byte for byte.", "step2.mark", (b) => { b.tokenPayload[NAMES.markClaim] = "Operator.example"; });
bad("mark-wrong-with-documents-there", ["N7", "N18"], "The mark is wrong and no pin is held, while the simulated web holds every document. The mark is checked before any fetch.", "step2.mark", (b) => { fetchedRoute(b); b.fetches = []; b.tokenPayload[NAMES.markClaim] = "firm.example"; });

// ───────────────────────── provider and ascription domain, one domain or two ─────────────────────────

const FIRM = "firm.example";
/** A firm whose agents are vouched for by `operator.example` speaks in its own name. */
const firm: Mut = (b) => {
  claim(b)["domain"] = FIRM;
  b.tokenPayload[NAMES.markClaim] = FIRM;
  b.ascriptionPins = { [FIRM]: [{ provider: DOMAIN, type: TYPE }] };
};
const fileOf = (domain: string, types: unknown[]): { body: string } => ({ body: JSON.stringify({ domain, types }) });
const KEY_DOCUMENTS = (keys: Obj[]): Build["documents"] => ({
  [KEY_FILE]: { body: JSON.stringify({ issuer: OPERATOR, jwks_uri: KEY_SET }) },
  [KEY_SET]: { body: JSON.stringify({ keys }) },
});
/** No pin of either kind: the ascription domain's file, then the provider's key file and key set, are fetched. */
function fetchedRoute(b: Build): void {
  const domain = claim(b)["domain"] as string;
  const types = domain === DOMAIN ? [{ type: TYPE }] : [{ type: TYPE, provider: DOMAIN }];
  b.documents = { [fileUrl(domain)]: fileOf(domain, types), ...KEY_DOCUMENTS(b.pins[OPERATOR]!) };
  b.pins = {};
  b.ascriptionPins = {};
  b.fetches = [fileUrl(domain), KEY_FILE, KEY_SET];
}
ok("valid-ascription-domain-differs-from-provider", ["section 1", "N18", "N19"], "A firm's agent, vouched for by `operator.example`, speaks in the firm's name: the mark and the act name `firm.example`, the agent identifier keeps the provider's host, and an ascription pin says that the firm uses that provider. The record names both.", firm);
ok("valid-fetched-one-domain", ["N7", "N19", "A.1"], "No pin. The domain's file has one entry without `provider`, which names the domain itself. Three requests, in this order: the file, the key file, the key set.", fetchedRoute);
ok("valid-fetched-two-domains", ["N7", "N19"], "No pin. The firm's file names `operator.example` as provider. The file is fetched from the firm's host, the keys from the provider's.", (b) => { firm(b); fetchedRoute(b); });
bad("two-domains-file-names-itself-only", ["N19"], "The firm's file has an entry without `provider`, so it names the firm itself; the act's provider is `operator.example`. The key file is not fetched.", "step2.ascription-no-entry", (b) => { firm(b); fetchedRoute(b); b.documents[fileUrl(FIRM)] = fileOf(FIRM, [{ type: TYPE }]); b.fetches = [fileUrl(FIRM)]; });
bad("two-domains-provider-never-chosen", ["N19", "section 6"], "A provider marks an agent for a domain whose file names another provider. A provider cannot speak for a domain that never chose it.", "step2.ascription-no-entry", (b) => { firm(b); fetchedRoute(b); b.documents[fileUrl(FIRM)] = fileOf(FIRM, [{ type: TYPE, provider: "other.example" }]); b.fetches = [fileUrl(FIRM)]; });
ok("valid-one-person-two-agents-first", ["N3", "N4", "section 6"], "One person is the provider and the ascription domain of several agents. This is the first: the provider's domain in the identifier is not a user identifier.", (b) => { setProvider(b, "alice.example"); claim(b)["domain"] = "alice.example"; b.tokenPayload[NAMES.markClaim] = "alice.example"; b.ascriptionPins = { "alice.example": [{ provider: "alice.example", type: TYPE }] }; });
ok("valid-one-person-two-agents-second", ["N3", "N4", "section 6"], "The same person's second agent: another random local part and another key under the same domain. Both records carry that one domain, so the two agents can be linked by it.", (b) => { setProvider(b, "alice.example"); setAgent(b, "aauth:Hy5nB2kQ8wLm1TxR6vJc9D@alice.example"); claim(b)["domain"] = "alice.example"; b.tokenPayload[NAMES.markClaim] = "alice.example"; b.ascriptionPins = { "alice.example": [{ provider: "alice.example", type: TYPE }] }; b.actSigner = K.otherAgent; (b.tokenPayload["cnf"] as Obj)["jwk"] = { ...K.otherAgent.jwk }; });

// ───────────────────────── the ascription domain's file (N19) ─────────────────────────

const withFile = (body: string | null, status?: number): Mut => (b) => {
  fetchedRoute(b);
  if (body === null) delete b.documents[fileUrl(DOMAIN)];
  else b.documents[fileUrl(DOMAIN)] = { body, ...(status === undefined ? {} : { status }) };
  b.fetches = [fileUrl(DOMAIN)];
};
const GOOD_FILE = JSON.stringify({ domain: DOMAIN, types: [{ type: TYPE }] });
bad("file-missing", ["N19"], "No pin, and the domain has no file (404). There is no default type, and no fall back to the provider alone. The key file is not fetched.", "step2.ascription-file", withFile(null));
bad("file-redirect", ["N9", "N19"], "The file's address answers 301. A redirect is not followed; any response but a 200 with a body is a failed fetch.", "step2.ascription-file", withFile(GOOD_FILE, 301));
bad("file-empty-body", ["N19"], "The file's address answers 200 with an empty body.", "step2.ascription-file", withFile(""));
bad("file-domain-of-another", ["N19"], "The file's `domain` is another domain than the one it was fetched for.", "step2.ascription-file", withFile(JSON.stringify({ domain: "other.example", types: [{ type: TYPE }] })));
bad("file-domain-absent", ["N19"], "The file has no `domain`.", "step2.ascription-file", withFile(JSON.stringify({ types: [{ type: TYPE }] })));
bad("file-types-not-an-array", ["N19"], "The file's `types` is an object.", "step2.ascription-file", withFile(JSON.stringify({ domain: DOMAIN, types: { type: TYPE } })));
bad("file-not-json", ["N19", "A.2"], "The file is not JSON.", "step2.ascription-file", withFile("domain: operator.example"));
bad("file-an-array", ["N19"], "The file is a JSON array.", "step2.ascription-file", withFile(JSON.stringify([{ domain: DOMAIN, types: [{ type: TYPE }] }])));
bad("file-duplicate-name-in-an-unused-entry", ["N19", "A.2"], "An entry that the act does not need has a duplicate member name. A breach of A.2's rules anywhere makes the whole file unusable; unlike a key set, no entry is judged alone.", "step2.ascription-file", withFile(`{"domain":"${DOMAIN}","types":[{"type":"${TYPE}"},{"type":"made-up-type-1","type":"made-up-type-1"}]}`));
bad("file-byte-order-mark", ["N19", "A.2"], "The file starts with a byte order mark.", "step2.ascription-file", withFile(`\uFEFF${GOOD_FILE}`));
bad("file-over-the-size-bound", ["N19", "section 4 defaults"], "The file is 262145 bytes: one over the default bound for a fetched document.", "step2.ascription-file", withFile(JSON.stringify({ domain: DOMAIN, types: [{ type: TYPE }], pad: "" }).replace('"pad":""', `"pad":"${"a".repeat(262145 - JSON.stringify({ domain: DOMAIN, types: [{ type: TYPE }], pad: "" }).length)}"`)));
ok("valid-file-exactly-the-size-bound", ["N19", "section 4 defaults"], "The file is exactly 262144 bytes.", (b) => { fetchedRoute(b); b.documents[fileUrl(DOMAIN)] = { body: JSON.stringify({ domain: DOMAIN, types: [{ type: TYPE }], pad: "" }).replace('"pad":""', `"pad":"${"a".repeat(262144 - JSON.stringify({ domain: DOMAIN, types: [{ type: TYPE }], pad: "" }).length)}"`) }; });
bad("file-types-empty", ["N19"], "The file's `types` is an empty array: it accepts none.", "step2.ascription-no-entry", withFile(JSON.stringify({ domain: DOMAIN, types: [] })));
bad("file-only-another-type", ["N19"], "The file's one entry is of a type the relying party does not know. It is skipped; no other type is tried.", "step2.ascription-no-entry", withFile(JSON.stringify({ domain: DOMAIN, types: [{ type: "made-up-type-1" }] })));
bad("file-provider-member-a-number", ["N19"], "The entry's `provider` is a number. The entry is skipped; such a `provider` is never read as absent, although the domain is its own provider here.", "step2.ascription-no-entry", withFile(JSON.stringify({ domain: DOMAIN, types: [{ type: TYPE, provider: 7 }] })));
bad("file-provider-member-null", ["N19"], "The entry's `provider` is `null`: present, and not a domain. The entry is skipped.", "step2.ascription-no-entry", withFile(JSON.stringify({ domain: DOMAIN, types: [{ type: TYPE, provider: null }] })));
bad("file-provider-member-with-scheme", ["N19"], "The entry's `provider` is `https://operator.example`: not a bare domain. The entry is skipped.", "step2.ascription-no-entry", withFile(JSON.stringify({ domain: DOMAIN, types: [{ type: TYPE, provider: OPERATOR }] })));
bad("file-provider-member-uppercase", ["N19"], "The entry's `provider` is the provider's domain with an uppercase letter. The entry is skipped.", "step2.ascription-no-entry", withFile(JSON.stringify({ domain: DOMAIN, types: [{ type: TYPE, provider: "Operator.example" }] })));
bad("file-provider-a-parent-domain", ["N19"], "The entry names `example`-level text that only ends like the provider's domain; providers are compared as whole strings, with no suffix match.", "step2.ascription-no-entry", (b) => { setProvider(b, "agents.operator.example"); withFile(JSON.stringify({ domain: DOMAIN, types: [{ type: TYPE, provider: DOMAIN }] }))(b); });
bad("file-type-not-a-string", ["N19"], "The entry's `type` is an array. The entry is skipped.", "step2.ascription-no-entry", withFile(JSON.stringify({ domain: DOMAIN, types: [{ type: [TYPE] }] })));
ok("valid-file-unknown-members-and-entries", ["N19"], "The file has an unknown top-level member, an entry that is a string, an entry of an unknown type, an entry with a malformed `provider`, and then the matching entry with an unknown member of its own. What is not known is ignored or skipped; entries are alternatives.", (b) => { fetchedRoute(b); b.documents[fileUrl(DOMAIN)] = { body: JSON.stringify({ domain: DOMAIN, "SYNTHETIC-later-member": ["https://time.example"], types: ["SYNTHETIC", { type: "made-up-type-1", provider: "other.example" }, { type: TYPE, provider: 7 }, { type: TYPE, "SYNTHETIC-extra": { any: 1 } }] }) }; });
ok("valid-file-explicit-provider-equal-to-domain", ["N19"], "The entry writes the domain itself as `provider`.", (b) => { fetchedRoute(b); b.documents[fileUrl(DOMAIN)] = fileOf(DOMAIN, [{ type: TYPE, provider: DOMAIN }]); });
ok("valid-file-several-providers", ["N19"], "The firm's file names two providers for the type; the act's provider is the second.", (b) => { firm(b); fetchedRoute(b); b.documents[fileUrl(FIRM)] = fileOf(FIRM, [{ type: TYPE, provider: "other.example" }, { type: TYPE, provider: DOMAIN }]); });

// ───────────────────────── the two kinds of pin (N19, N9) ─────────────────────────

ok("valid-keys-pinned-file-fetched", ["N19", "N9"], "Keys are pinned for the provider and no ascription pin is held: the file is still read, and no key file is fetched.", (b) => { const pins = b.pins; fetchedRoute(b); b.pins = pins; b.fetches = [fileUrl(DOMAIN)]; });
ok("valid-ascription-pin-keys-fetched", ["N19", "N9"], "An ascription pin is held and no keys are pinned: no file is read for the domain, and the keys are fetched.", (b) => { const pin = b.ascriptionPins; fetchedRoute(b); b.ascriptionPins = pin; b.fetches = [KEY_FILE, KEY_SET]; });
bad("keys-pinned-file-does-not-name-provider", ["N19"], "Keys are pinned for the provider, but the domain's file names another provider. A key pin alone does not say that the domain uses the provider.", "step2.ascription-no-entry", (b) => { const pins = b.pins; fetchedRoute(b); b.pins = pins; b.documents[fileUrl(DOMAIN)] = fileOf(DOMAIN, [{ type: TYPE, provider: "other.example" }]); b.fetches = [fileUrl(DOMAIN)]; });
bad("ascription-pin-exclusive-other-provider", ["N19"], "The relying party pinned that the firm uses `other.example`. An act arrives for the firm under `operator.example`, whose keys it also pinned, and the firm's own file now names `operator.example`. With an ascription pin no file is read for that domain, and only the pinned pairs are accepted.", "step2.ascription-no-entry", (b) => { firm(b); b.ascriptionPins = { [FIRM]: [{ provider: "other.example", type: TYPE }] }; b.documents = { [fileUrl(FIRM)]: fileOf(FIRM, [{ type: TYPE, provider: DOMAIN }]) }; });
bad("ascription-pin-other-type", ["N19"], "The ascription pin names the provider with another type.", "step2.ascription-no-entry", (b) => { b.ascriptionPins = { [DOMAIN]: [{ provider: DOMAIN, type: "made-up-type-1" }] }; });
bad("ascription-pin-with-no-pairs", ["N19"], "The relying party holds an ascription pin for the domain with no pair in it: it accepts no provider for that domain, and reads no file.", "step2.ascription-no-entry", (b) => { b.ascriptionPins = { [DOMAIN]: [] }; b.documents = { [fileUrl(DOMAIN)]: { body: GOOD_FILE } }; });
ok("valid-ascription-pin-two-pairs", ["N19"], "The ascription pin holds two pairs; the act's is the second.", (b) => { b.ascriptionPins = { [DOMAIN]: [{ provider: "other.example", type: TYPE }, { provider: DOMAIN, type: TYPE }] }; });
bad("no-pin-and-no-source-answer", ["N19", "N1"], "No ascription pin for this domain (another domain is pinned) and no file.", "step2.ascription-file", (b) => { b.ascriptionPins = { "other.example": [{ provider: DOMAIN, type: TYPE }] }; b.fetches = [fileUrl(DOMAIN)]; });

// ───────────────────────── names that are never fetched (N19) ─────────────────────────

const localLabel = (host: string): Mut => (b) => {
  setProvider(b, host);
  claim(b)["domain"] = host;
  b.tokenPayload[NAMES.markClaim] = host;
  b.ascriptionPins = { [host]: [{ provider: host, type: TYPE }] };
};
for (const label of ["invalid", "test", "localhost"] as const) {
  ok(`valid-local-label-${label}-both-pins`, ["N19", "section 1"], `Provider and ascription domain are the local label \`home.${label}\`; the relying party holds both pins. Nothing is fetched.`, localLabel(`home.${label}`));
  bad(`never-fetched-ascription-${label}`, ["N19", "N7"], `The ascription domain is \`home.${label}\` and no ascription pin is held. No fetch is made for such a host, so the act is invalid offline.`, "step2.never-fetched-ascription", (b) => { localLabel(`home.${label}`)(b); b.ascriptionPins = {}; });
  bad(`never-fetched-provider-${label}`, ["N19", "N7"], `The provider's domain is \`home.${label}\` and no keys are pinned for it; the ascription pin is held.`, "step2.never-fetched-provider", (b) => { localLabel(`home.${label}`)(b); b.pins = {}; });
}
ok("valid-local-label-as-ascription-domain-only", ["N19"], "The ascription domain is a local label with an ascription pin; the provider is an ordinary domain whose keys are pinned.", (b) => { claim(b)["domain"] = "family.test"; b.tokenPayload[NAMES.markClaim] = "family.test"; b.ascriptionPins = { "family.test": [{ provider: DOMAIN, type: TYPE }] }; });
bad("never-fetched-ascription-documents-there", ["N19", "N7"], "The ascription domain ends in `test`, no pin is held, and the simulated web would answer for that host. Nothing is requested.", "step2.never-fetched-ascription", (b) => { claim(b)["domain"] = "family.test"; b.tokenPayload[NAMES.markClaim] = "family.test"; b.ascriptionPins = {}; b.documents = { [fileUrl("family.test")]: fileOf("family.test", [{ type: TYPE, provider: DOMAIN }]) }; });
ok("valid-last-label-only-contains-test", ["N19"], "The domain's last label is `testing`: it only begins like a label that is never fetched.", (b) => { setProvider(b, "home.testing"); claim(b)["domain"] = "home.testing"; b.tokenPayload[NAMES.markClaim] = "home.testing"; b.ascriptionPins = {}; const keys = b.pins["https://home.testing"]!; b.pins = {}; b.documents = { [fileUrl("home.testing")]: fileOf("home.testing", [{ type: TYPE }]), "https://home.testing/.well-known/aauth-agent.json": { body: JSON.stringify({ issuer: "https://home.testing", jwks_uri: "https://home.testing/keys" }) }, "https://home.testing/keys": { body: JSON.stringify({ keys }) } }; b.fetches = [fileUrl("home.testing"), "https://home.testing/.well-known/aauth-agent.json", "https://home.testing/keys"]; });
bad("key-set-on-a-never-fetched-host", ["N19", "N9"], "The key file names a key set on a host that ends in `invalid`. For a host that a key file names the test is made when that file is read: the key set is not requested.", "step2.token-invalid", (b) => { fetchedRoute(b); b.documents[KEY_FILE] = { body: JSON.stringify({ issuer: OPERATOR, jwks_uri: "https://keys.invalid/jwks.json" }) }; b.fetches = [fileUrl(DOMAIN), KEY_FILE]; });
bad("key-set-on-a-never-fetched-host-trailing-dot", ["N19", "N9"], "The key file names a key set on `keys.localhost.`, written with a trailing dot. The dot is no label: the last label is `localhost`, and the key set is not requested.", "step2.token-invalid", (b) => { fetchedRoute(b); b.documents[KEY_FILE] = { body: JSON.stringify({ issuer: OPERATOR, jwks_uri: "https://keys.localhost./jwks.json" }) }; b.documents["https://keys.localhost./jwks.json"] = b.documents[KEY_SET]!; b.fetches = [fileUrl(DOMAIN), KEY_FILE]; });

// ───────────────────────── policy on the pair (section 4, N7, N8) ─────────────────────────

ok("valid-policy-names-the-ascription-domain", ["section 4", "N8"], "The policy lists the ascription domain alone; the provider is left unrestricted.", (b) => { firm(b); b.policy = { accept: [{ ascription: FIRM }] }; });
ok("valid-policy-names-the-pair", ["section 4"], "The policy lists the pair of ascription domain and provider.", (b) => { firm(b); b.policy = { accept: [{ ascription: FIRM, provider: DOMAIN }] }; });
ok("valid-policy-names-the-type-alone", ["section 4"], "The policy's one entry names the identity type and neither domain: every pair of that type is accepted.", (b) => { b.policy = { accept: [{ type: TYPE }] }; });
ok("valid-policy-entry-names-nothing", ["section 4"], "The policy's one entry names nothing; each name it leaves out is unrestricted, so it accepts every pair. It is a list, and not an empty one.", (b) => { b.policy = { accept: [{}] }; });
bad("policy-pair-other-provider", ["section 4", "N7"], "The policy lists the firm with another provider than the act's.", "step2.policy", (b) => { firm(b); b.policy = { accept: [{ ascription: FIRM, provider: "other.example" }] }; });
bad("policy-provider-listed-ascription-not", ["section 4"], "The policy lists pairs; the act's provider is in one of them, its ascription domain in none.", "step2.policy", (b) => { firm(b); b.policy = { accept: [{ ascription: "other.example", provider: DOMAIN }] }; });
bad("policy-type-not-accepted", ["section 4", "N17"], "The policy accepts another type only. The act's type is one this relying party implements and does not accept.", "step2.policy", (b) => { b.policy = { accept: [{ type: "made-up-type-1" }] }; });
bad("policy-refuses-before-any-fetch", ["N7"], "No pin is held and the web holds every document; the policy does not list the ascription domain. Nothing is requested.", "step2.policy", (b) => { fetchedRoute(b); b.fetches = []; b.policy = { accept: [{ ascription: "other.example" }] }; });

// ───────────────────────── the order of fetches, the cache and the one refresh (N7, N9) ─────────────────────────

const cached = (body: string, ageSeconds: number): { body: string; ageSeconds: number } => ({ body, ageSeconds });
const STALE_FILE = JSON.stringify({ domain: DOMAIN, types: [{ type: TYPE, provider: "other.example" }] });
ok("valid-cached-file-and-keys", ["N7"], "The file, the key file and the key set are in the cache, an hour old. Nothing is requested.", (b) => { fetchedRoute(b); b.cachedDocuments = Object.fromEntries(Object.entries(b.documents).map(([u, d]) => [u, cached(d.body, 3600)])); b.documents = {}; b.fetches = []; });
ok("valid-cached-file-exactly-24-hours", ["N7", "defaults"], "The cached file is exactly 24 hours old: the oldest that may be used.", (b) => { const pins = b.pins; fetchedRoute(b); b.pins = pins; b.cachedDocuments = { [fileUrl(DOMAIN)]: cached(GOOD_FILE, 86400) }; b.documents = {}; b.fetches = []; });
bad("cached-file-too-old-and-gone", ["N7"], "The cached file is one second older than 24 hours, and the file is no longer there. A cached document is never used beyond its maximum age, even when a fetch fails.", "step2.ascription-file", (b) => { const pins = b.pins; fetchedRoute(b); b.pins = pins; b.cachedDocuments = { [fileUrl(DOMAIN)]: cached(GOOD_FILE, 86401) }; b.documents = {}; b.fetches = [fileUrl(DOMAIN)]; });
ok("valid-refresh-of-the-file-for-a-new-provider", ["N7"], "The cached file, an hour old, names another provider; the domain has since added this one. One refresh of the file, then the first fetch of the keys.", (b) => { fetchedRoute(b); b.cachedDocuments = { [fileUrl(DOMAIN)]: cached(STALE_FILE, 3600) }; });
bad("refresh-of-the-file-still-without-the-provider", ["N7"], "The cached file names another provider, and so does the file as it is now. One refresh; the key file is not fetched.", "step2.ascription-no-entry", (b) => { fetchedRoute(b); b.cachedDocuments = { [fileUrl(DOMAIN)]: cached(STALE_FILE, 3600) }; b.documents[fileUrl(DOMAIN)] = { body: STALE_FILE }; b.fetches = [fileUrl(DOMAIN)]; });
bad("refresh-refused-within-a-minute", ["N7"], "The cached file was fetched 30 seconds ago, for the first time, and does not name the provider; the file as it is now does. A document is fetched at most once per minute, the first fetch included: a refresh is refused while the copy in hand was fetched less than a minute ago. Nothing is requested, and the act is invalid.", "step2.ascription-no-entry", (b) => { fetchedRoute(b); b.cachedDocuments = { [fileUrl(DOMAIN)]: cached(STALE_FILE, 30) }; b.fetches = []; });
bad("refresh-fails-cached-copy-stands", ["N7"], "The cached file does not name the provider and the refresh answers 404. The failed refresh leaves the cached copy in use, and that copy does not name the provider.", "step2.ascription-no-entry", (b) => { fetchedRoute(b); b.cachedDocuments = { [fileUrl(DOMAIN)]: cached(STALE_FILE, 3600) }; delete b.documents[fileUrl(DOMAIN)]; b.fetches = [fileUrl(DOMAIN)]; });
ok("valid-refresh-of-the-keys-only", ["N7"], "The cached file names the provider; the cached key set lacks the token's `kid`, and the provider has since added the key. The one refresh fetches the key file and its key set again, and not the domain's file.", (b) => { fetchedRoute(b); const now = b.documents; b.cachedDocuments = { [fileUrl(DOMAIN)]: cached(GOOD_FILE, 3600), [KEY_FILE]: cached(now[KEY_FILE]!.body, 3600), [KEY_SET]: cached(JSON.stringify({ keys: [{ ...K.otherProvider.jwk, kid: "SYNTHETIC-op-key-old" }] }), 3600) }; b.fetches = [KEY_FILE, KEY_SET]; });
bad("one-retry-per-check", ["N7"], "The cached file does not name the provider and the cached key set lacks the token's `kid`; both have changed since. The one retry of this check is spent on the file, so the keys are not refreshed and the act is invalid; a second act would pass.", "step2.token-kid-miss", (b) => { fetchedRoute(b); const now = b.documents; b.cachedDocuments = { [fileUrl(DOMAIN)]: cached(STALE_FILE, 3600), [KEY_FILE]: cached(now[KEY_FILE]!.body, 3600), [KEY_SET]: cached(JSON.stringify({ keys: [{ ...K.otherProvider.jwk, kid: "SYNTHETIC-op-key-old" }] }), 3600) }; b.fetches = [fileUrl(DOMAIN)]; });
bad("key-set-over-the-size-bound", ["section 4 defaults", "N9"], "The key set is 262145 bytes: one over the default bound for a fetched document.", "step2.token-invalid", (b) => { fetchedRoute(b); const body = b.documents[KEY_SET]!.body; b.documents[KEY_SET] = { body: body.replace('{"keys":', `{"pad":"${"a".repeat(262145 - body.length - 9)}","keys":`) }; });

// ───────────────────────── an access credential is no approval of an act (N11) ─────────────────────────

const ACT_KEY_JWK: Obj = { ...K.agentEd.jwk };
ok("access-credential-naming-the-act-key-is-skipped", ["N11"], "A user's credential that was issued for access to a resource names the act key and no agent identifier. It is the user's yes to requests, not to acts: it does not count, and the act is the provider's alone.", (b) => { const { agent: _a, ...rest } = standingProof(1).payload; b.standing = [{ ...standingProof(1), payload: { ...rest, agent_key: ACT_KEY_JWK, access: true } }]; });
ok("access-credential-naming-the-agent-identifier-counts", ["N11", "N10"], "A credential issued for access that also names the agent identifier, with a scope the relying party reads as covering this act, counts.", (b) => { b.standing = [{ ...standingProof(1), payload: { ...standingProof(1).payload, agent_key: ACT_KEY_JWK, access: true } }]; }, [{ id: USER1, basis: ["standing"] }]);
ok("valid-proof-naming-the-act-key-not-for-access", ["N10", "N11"], "The same proof without the access mark names only the act key and counts, as before.", (b) => { const { agent: _a, ...rest } = standingProof(1).payload; b.standing = [{ ...standingProof(1), payload: { ...rest, agent_key: ACT_KEY_JWK } }]; }, [{ id: USER1, basis: ["standing"] }]);

// ───────────────────────── conversation and answer (N20) ─────────────────────────

const DIGEST_R = sha256b64u("SYNTHETIC the act that started the conversation");
const DIGEST_D = sha256b64u("SYNTHETIC the act that is answered");
const respellDigest = (d: string): string => `${d.slice(0, -1)}${String.fromCharCode(d.charCodeAt(d.length - 1) + 1)}`;
ok("valid-reply-claim", ["N20", "step 8"], "The act names the act it answers. The record carries the claim as `in_reply_to`, as claimed; whether an act with that digest exists is for the relying party's own records.", (b) => { b.actPayload[NAMES.replyClaim] = DIGEST_D; });
ok("valid-thread-and-reply-claims", ["N20", "step 8"], "The act names a conversation and the act it answers.", (b) => { b.actPayload[NAMES.threadClaim] = DIGEST_R; b.actPayload[NAMES.replyClaim] = DIGEST_D; });
ok("valid-first-reply-thread-equals-reply", ["N20", "A.4"], "A first reply: the act it answers started the conversation, so both claims hold the same digest.", (b) => { b.actPayload[NAMES.threadClaim] = DIGEST_D; b.actPayload[NAMES.replyClaim] = DIGEST_D; });
ok("valid-thread-claim-alone", ["N20"], "The act names a conversation and no act it answers.", (b) => { b.actPayload[NAMES.threadClaim] = DIGEST_R; });
for (const [which, name] of [["thread", NAMES.threadClaim], ["reply", NAMES.replyClaim]] as const) {
  bad(`${which}-claim-42-characters`, ["N20", "A.2"], `\`${name}\` is 42 characters.`, "step1.conversation-claim", (b) => { b.actPayload[name] = DIGEST_R.slice(0, 42); });
  bad(`${which}-claim-a-number`, ["N20", "A.2"], `\`${name}\` is a number.`, "step1.conversation-claim", (b) => { b.actPayload[name] = 7; });
  bad(`${which}-claim-null`, ["N20", "A.2"], `\`${name}\` is \`null\`: present, and not a digest.`, "step1.conversation-claim", (b) => { b.actPayload[name] = null; });
  bad(`${which}-claim-padded`, ["N20", "A.2"], `\`${name}\` is a digest with padding.`, "step1.conversation-claim", (b) => { b.actPayload[name] = `${DIGEST_R}=`; });
  bad(`${which}-claim-not-the-one-spelling`, ["N20", "A.2"], `\`${name}\` decodes to 32 bytes but is written with an unused last bit set: not the one encoding of its bytes.`, "step1.conversation-claim", (b) => { b.actPayload[name] = respellDigest(DIGEST_R.slice(0, 42) + "A"); });
}

// ───────────────────────── the replay key holds the provider's domain and the type (step 7) ─────────────────────────

const firmBesideOwnDomain: Mut = (b) => { firm(b); b.ascriptionPins = { ...b.ascriptionPins, [DOMAIN]: [{ provider: DOMAIN, type: TYPE }] }; };
ok("valid-firm-with-both-ascription-pins-held", ["step 7"], "Control for the next case: the act in the firm's name alone is accepted.", firmBesideOwnDomain);
bad("replay-same-agent-under-another-ascription-domain", ["step 7", "section 6"], "The same agent sends the same `jti` again, now marked for another ascription domain. The replay key holds the recipient, the provider's domain, the type, the agent identifier and `jti`, and not the ascription domain: the second copy is refused.", "step7.replay-or-nonce", firmBesideOwnDomain, [(b) => { void b; }]);

// ───────────────────────── the points the text now settles (N7, A.3) ─────────────────────────

const OLD_KEY_SET = JSON.stringify({ keys: [{ ...K.otherProvider.jwk, kid: "SYNTHETIC-op-key-old" }] });
ok("valid-key-set-refreshed-though-key-file-under-the-floor", ["N7"], "The cached key set lacks the token's `kid`. The cached key file was fetched 30 seconds ago, so its refresh is refused; the key set is still refreshed, at the `jwks_uri` of the key file in hand. One request.", (b) => { fetchedRoute(b); const now = b.documents; b.cachedDocuments = { [fileUrl(DOMAIN)]: cached(GOOD_FILE, 3600), [KEY_FILE]: cached(now[KEY_FILE]!.body, 30), [KEY_SET]: cached(OLD_KEY_SET, 3600) }; b.fetches = [KEY_SET]; });
ok("valid-key-set-refreshed-though-key-file-refresh-fails", ["N7"], "The cached key set lacks the token's `kid`, and the refresh of the key file answers 404. The cached key file stays in use, and the key set is still refreshed at its `jwks_uri`.", (b) => { fetchedRoute(b); const now = b.documents; b.cachedDocuments = { [fileUrl(DOMAIN)]: cached(GOOD_FILE, 3600), [KEY_FILE]: cached(now[KEY_FILE]!.body, 3600), [KEY_SET]: cached(OLD_KEY_SET, 3600) }; delete b.documents[KEY_FILE]; b.fetches = [KEY_FILE, KEY_SET]; });
ok("valid-expired-copy-fetched-again-is-not-the-retry", ["N7"], "The cached file of the domain is one second past its maximum age and is fetched again: an ordinary fetch, not the retry. The cached key set lacks the token's `kid`, and the one retry is still there for it.", (b) => { fetchedRoute(b); const now = b.documents; b.cachedDocuments = { [fileUrl(DOMAIN)]: cached(GOOD_FILE, 86401), [KEY_FILE]: cached(now[KEY_FILE]!.body, 3600), [KEY_SET]: cached(OLD_KEY_SET, 3600) }; b.fetches = [fileUrl(DOMAIN), KEY_FILE, KEY_SET]; });
bad("token-no-kid-nothing-fetched", ["A.3", "N7"], "The token's header has no `kid`, no pin is held and the web holds every document. The token's header is judged before any fetch: it is not a `kid` miss, nothing is requested and no refresh is spent.", "step2.token-header", (b) => { fetchedRoute(b); b.fetches = []; b.tokenHeader = { alg: "Ed25519", typ: "aa-agent+jwt" }; });
bad("token-kid-a-number-nothing-fetched", ["A.3", "N7"], "The token's `kid` is a number.", "step2.token-header", (b) => { fetchedRoute(b); b.fetches = []; b.tokenHeader = { alg: "Ed25519", typ: "aa-agent+jwt", kid: 7 }; });
bad("token-alg-not-a-row-nothing-fetched", ["A.3", "N7", "Appendix B"], "The token's `alg` is not a row of Appendix B; no pin is held. Judged before any fetch.", "step2.token-header", (b) => { fetchedRoute(b); b.fetches = []; b.tokenHeader = { alg: "RS256", typ: "aa-agent+jwt", kid: KID }; });
bad("token-iat-absent", ["A.3"], "The token has no `iat`. `iat` and `exp` are present and JSON numbers; without `iat` the bound on the token's lifetime would not apply.", "step2.times", (b) => { delete b.tokenPayload["iat"]; });
bad("token-iat-a-string", ["A.3"], "The token's `iat` is a string of digits.", "step2.times", (b) => { b.tokenPayload["iat"] = "1797000000"; });
bad("token-cnf-crv-absent", ["A.3", "Appendix B"], "The agent's key has no `crv`. `kty` and, where the row has one, `crv` are present and match `alg`.", "step2.cnf-key", (b) => { delete cnfJwk(b)["crv"]; });
bad("token-provider-key-crv-absent", ["A.3", "Appendix B"], "The provider's key that the token selects has no `crv`.", "step2.token-invalid", (b) => { const { crv: _c, ...k } = K.providerEd.jwk; b.pins = { [OPERATOR]: [{ ...k, kid: KID }] }; });
bad("token-es256-cnf-crv-absent", ["A.3", "Appendix B ES256"], "An ES256 agent key without `crv`.", "step2.cnf-key", (b) => { swapAlgEs256(b); delete cnfJwk(b)["crv"]; });
bad("key-file-duplicate-jwks-uri", ["A.3", "A.2"], "The key file has two `jwks_uri` members. It is read under A.2's rules as the file of N19 is: a breach anywhere makes it unusable, so no key set is requested at either address.", "step2.token-invalid", (b) => { fetchedRoute(b); b.documents[KEY_FILE] = { body: `{"issuer":"${OPERATOR}","jwks_uri":"https://other.example/jwks.json","jwks_uri":"${KEY_SET}"}` }; b.fetches = [fileUrl(DOMAIN), KEY_FILE]; });
bad("key-file-number-out-of-range", ["A.3", "A.2"], "The key file holds a number that converts to infinity in a member nobody reads.", "step2.token-invalid", (b) => { fetchedRoute(b); b.documents[KEY_FILE] = { body: `{"issuer":"${OPERATOR}","jwks_uri":"${KEY_SET}","x":1e999}` }; b.fetches = [fileUrl(DOMAIN), KEY_FILE]; });
bad("key-set-outer-object-duplicate-keys", ["A.3", "A.2"], "The key set's outer object has two `keys` members. The outer object is read under A.2's rules; only the entries are judged alone.", "step2.token-invalid", (b) => { fetchedRoute(b); const good = b.documents[KEY_SET]!.body; b.documents[KEY_SET] = { body: `{"keys":[],${good.slice(1)}` }; });

// ───────────────────────── the form of the URL a key file names (N9) ─────────────────────────

const keySetAt = (url: string, served = true): Mut => (b) => {
  fetchedRoute(b);
  b.documents[KEY_FILE] = { body: JSON.stringify({ issuer: OPERATOR, jwks_uri: url }) };
  if (served) b.documents[url] = b.documents[KEY_SET]!;
  b.fetches = [fileUrl(DOMAIN), KEY_FILE];
};
const P = ["N9", "N19", "the form of the key set's URL"];
bad("key-set-url-host-percent-encoded", P, "The key file names `https://keys.localhos%74/jwks.json`. A URL parser would decode the host to `keys.localhost`; read as written, its last label is not one of the three. The host of a key set's URL is in the form A.3 gives for `iss`, so no character of it is percent-encoded: the key file is unusable, and nothing is requested from that host.", "step2.token-invalid", keySetAt("https://keys.localhos%74/jwks.json"));
bad("key-set-url-host-uppercase", P, "The key file names a key set on `Keys.Example`: an uppercase letter in the host.", "step2.token-invalid", keySetAt("https://Keys.Example/jwks.json"));
bad("key-set-url-with-port", P, "The key file names a key set at a port. This is stricter than the pin, which asks only for `https`.", "step2.token-invalid", keySetAt("https://operator.example:8443/jwks.json"));
bad("key-set-url-with-user-information", P, "The key file names a key set with user information before the host.", "step2.token-invalid", keySetAt("https://user@operator.example/jwks.json"));
bad("key-set-url-with-fragment", P, "The key file names a key set with a fragment.", "step2.token-invalid", keySetAt("https://operator.example/jwks.json#keys"));
bad("key-set-url-with-a-space", P, "The key file names a key set whose path holds a space, a character RFC 3986 does not allow.", "step2.token-invalid", keySetAt("https://operator.example/jwks .json"));
bad("key-set-url-host-one-label", P, "The key file names a key set on a one-label host.", "step2.token-invalid", keySetAt("https://keys/jwks.json"));
ok("valid-key-set-url-with-query-and-escapes", P, "The key file names a key set with a query and a percent-encoded character in its path; both are allowed after the host.", (b) => { keySetAt("https://operator.example/keys%20v2/jwks.json?set=1&v=2")(b); b.fetches = [fileUrl(DOMAIN), KEY_FILE, "https://operator.example/keys%20v2/jwks.json?set=1&v=2"]; });
ok("valid-key-set-on-another-host", P, "The key file names a key set on another host, in the same form. The pin allows that, and so does this text.", (b) => { keySetAt("https://keys.example/jwks.json")(b); b.fetches = [fileUrl(DOMAIN), KEY_FILE, "https://keys.example/jwks.json"]; });

// ───────────────────────── a cached document belongs to one kind at one URL (N7, N9) ─────────────────────────

// A sender with a domain of its own publishes a key file that names another party's ascription file as its key
// set. Its own act is invalid. What matters is what it leaves behind in the relying party's cache.
const SENDER = "sender.example";
const senderAct: Mut = (b) => { setProvider(b, SENDER); claim(b)["domain"] = SENDER; b.tokenPayload[NAMES.markClaim] = SENDER; b.actPayload["jti"] = "SYNTHETIC-sender-1"; };
const senderDocuments = (victimFile: string): Build["documents"] => ({
  [fileUrl(SENDER)]: fileOf(SENDER, [{ type: TYPE }]),
  [`https://${SENDER}/.well-known/aauth-agent.json`]: { body: JSON.stringify({ issuer: `https://${SENDER}`, jwks_uri: victimFile }) },
});
cases.push({ id: "valid-another-partys-key-file-names-this-file-as-its-key-set-cold", rules: ["N7", "N9", "a document is a kind at a URL"], about: "First a sender's act is checked whose key file names this domain's ascription file as its key set: that act is invalid, since the file is no key set. Then this act arrives. The failed read of the URL as a key set is not remembered against the file itself: the file is requested as what it is, and the act is valid.", expect: "valid", mut: (b) => { fetchedRoute(b); Object.assign(b.documents, senderDocuments(fileUrl(DOMAIN))); b.fetches = [fileUrl(DOMAIN), KEY_FILE, KEY_SET]; }, earlier: [senderAct] });
cases.push({ id: "valid-another-partys-key-file-names-this-file-as-its-key-set-warm", rules: ["N7", "N9", "a document is a kind at a URL"], about: "The relying party holds this domain's file in its cache, an hour old, naming another provider. First the sender's act is checked, whose key file names that file's URL as its key set; then this act, for which the file must be refreshed. The cached file is not handed to the key reader, and the sender's failed read does not use up the file's refresh: the file is refreshed and the act is valid.", expect: "valid", mut: (b) => { fetchedRoute(b); Object.assign(b.documents, senderDocuments(fileUrl(DOMAIN))); b.cachedDocuments = { [fileUrl(DOMAIN)]: cached(STALE_FILE, 3600) }; b.fetches = [fileUrl(DOMAIN), KEY_FILE, KEY_SET]; }, earlier: [senderAct] });

export function buildCases(): VectorCase[] {
  const seen = new Set<string>();
  return cases.map((c) => {
    if (seen.has(c.id)) throw new Error(`duplicate case id ${c.id}`);
    seen.add(c.id);
    const b = base();
    c.mut?.(b);
    const r = render(b);
    const before = (c.before ?? []).map((m) => {
      const bb = base();
      m(bb);
      return render(bb).bundle;
    });
    const delegators = c.delegators ?? [];
    const earlier = (c.earlier ?? []).map((m) => {
      const bb = base();
      m(bb);
      return render(bb).bundle;
    });
    return {
      id: c.id,
      rules: c.rules,
      about: c.about,
      now: b.now,
      relyingParty: b.relyingParty,
      policy: b.policy,
      pinnedKeys: b.pins,
      ascriptionPins: b.ascriptionPins,
      documents: b.documents,
      cachedDocuments: b.cachedDocuments,
      proofState: b.proofState,
      issuedNonces: b.issuedNonces,
      ...(b.noncesIssuedForOtherUses !== undefined ? { noncesIssuedForOtherUses: b.noncesIssuedForOtherUses } : {}),
      before,
      ...(earlier.length > 0 ? { earlier } : {}),
      bundle: r.bundle,
      expect:
        c.expect === "valid"
          ? {
              valid: true,
              tier: delegators.length > 0 ? "user and provider" : "provider alone",
              record: {
                act_digest: r.actDigest,
                agent: r.agent,
                provider: r.provider,
                ascription: r.ascription,
                type: r.type,
                delegators,
                ...(r.thread === undefined ? {} : { thread: r.thread }),
                ...(r.replyTo === undefined ? {} : { in_reply_to: r.replyTo }),
                verified_at: b.now,
              },
              fetches: b.fetches,
            }
          : { valid: false, reason: c.expect, fetches: b.fetches },
    };
  });
}
