// Section 4 of the specification: the check, steps 1-8.
//
// Input: the bundle as received, the relying party's own identifiers, and its policy.
// Output: invalid, or valid with a record. There is no other outcome and no fallback (N7).
//
// Order (N7): every check that needs no key runs before the key source is asked; step 7 runs only after
// every check in steps 1-6 has passed; step 8 is last. Nothing is written to the store before step 7.

import { createHash } from "node:crypto";
import { checkPublicJwk, isImplementedAlg, precheckSignature, verifyEquation, APPENDIX_B_ALGS, type Alg } from "./algorithms.ts";
import { decodeUtf8, isBase64url } from "./base64url.ts";
import type { AscriptionAnswer, AscriptionSource } from "./ascription.ts";
import { isDomainName, isNeverFetchedHost } from "./domain.ts";
import { checkActHeader, checkTokenHeader } from "./header.ts";
import { parseCompactJws } from "./jws.ts";
import type { KeySet, ProviderKeySource } from "./keys.ts";
import { AGENT_ID_SCHEME, AGENT_TOKEN_DWK, WIRE_NAMES, type WireNames } from "./names.ts";
import { countProofs, proofDigest, type Delegator, type ProofEvaluator } from "./proofs.ts";
import type { CommitStore } from "./store.ts";
import { isObject, parseStrictJson, toPlain, type Json, type JsonObject } from "./strict_json.ts";

/**
 * The relying party's own identifiers (section 3, "To"). Section 4: never an origin it does not alone answer
 * for, such as that of a platform that runs other agents. A relying party that runs its own agent on its own
 * site gives that site's origin here. The check cannot know who answers for an origin; the caller does.
 */
export interface RelyingParty {
  /** Its agent identifier, if it has one. */
  readonly agentId?: string;
  /** Its origin, if it alone answers for it. */
  readonly origin?: string;
  /** Each group identifier it is, by its own current state, a member of (N16). */
  readonly groupIds?: readonly string[];
}

export interface Policy {
  /**
   * Algorithms accepted for the act. Default: the rows of Appendix B. The draft SLH-DSA identifiers
   * (pending registration) are accepted only if they are named here.
   */
  readonly actAlgs?: readonly Alg[];
  /** Algorithms accepted for the agent token. Same default and same rule for the draft identifiers. */
  readonly tokenAlgs?: readonly Alg[];
  /**
   * Section 4: "Policy names an ascription domain, a provider or the pair of both, each with an
   * identity type, by exact string; an entry that names only one of the two leaves the other unrestricted."
   * Both names are bare domains. With no list, every pair is accepted, so any bundle causes fetches from the
   * hosts it names. A list that is empty accepts none.
   */
  readonly accept?: readonly AcceptEntry[];
  /** Default 60 s. */
  readonly skewSeconds?: number;
  /** Maximum `exp - iat` of the agent token. Default 24 h. */
  readonly maxTokenLifetimeSeconds?: number;
  /** Maximum `exp - iat` of the act. Default 5 minutes. */
  readonly maxActLifetimeSeconds?: number;
  /** Whether the act must carry a nonce this relying party issued for acts. Default false. */
  readonly requireNonce?: boolean;
  /**
   * A.2: "A relying party MAY bound the size of a bundle, the number of proofs and the depth of JSON nesting
   * ...; a bundle beyond its bound is invalid." This relying party's bound on the size. Default 262144 bytes.
   */
  readonly maxBundleBytes?: number;
  /** The same permission: this relying party's bound on the number of proofs. Default 32. */
  readonly maxProofs?: number;
}

/** One entry of a relying party's policy. A member that is absent leaves that name unrestricted. */
export interface AcceptEntry {
  readonly ascription?: string;
  readonly provider?: string;
  readonly type?: string;
}

export interface Dependencies {
  /** The relying party's clock, in seconds since the epoch. */
  readonly now: () => number;
  readonly keys: ProviderKeySource;
  /** N19: what each ascription domain says about its providers, from its file or from an ascription pin. */
  readonly ascriptions: AscriptionSource;
  readonly store: CommitStore;
  /** One evaluator per proof format the relying party verifies. Default: none, so no proof counts. */
  readonly proofEvaluators?: readonly ProofEvaluator[];
  /** Wire names. Default: the names of the specification (`WIRE_NAMES`). */
  readonly names?: WireNames;
}

/** Step 8. The record is local, not a wire object; only it grants a tier. */
export interface AttributionRecord {
  readonly act_digest: string;
  /** The act's `iss`. It names an agent only together with `provider`. */
  readonly agent: string;
  /** The provider's bare domain. It rests on the provider's signature. */
  readonly provider: string;
  /** The ascription domain. It rests on the mark and on that domain's file as fetched, or on a pin. */
  readonly ascription: string;
  /** The act's `ascription.type`. */
  readonly type: string;
  readonly delegators: readonly Delegator[];
  /** N20: the act's claims, as claimed and never as checked. Present only when the act carries them. */
  readonly thread?: string;
  readonly in_reply_to?: string;
  /** The time of the check, in seconds since the epoch (step 8). */
  readonly verified_at: number;
}

/**
 * An invalid result carries a reason code for diagnosis and nothing from the bundle (N1).
 * Reason codes belong to this implementation, not to the specification.
 */
export type Verdict =
  | { readonly valid: false; readonly reason: string }
  | {
      readonly valid: true;
      readonly record: AttributionRecord;
      /** Notes of this implementation, outside the record: for example, a proof evaluator that failed. */
      readonly diagnostics: readonly string[];
    };

export type Tier = "user and provider" | "provider alone";

/** Section 2: the tier is read from the record only. An act with no record is anonymous. */
export function tierOf(record: AttributionRecord): Tier {
  return record.delegators.length > 0 ? "user and provider" : "provider alone";
}

const invalid = (reason: string): Verdict => ({ valid: false, reason });

const SHA256_BASE64URL_LENGTH = 43;

/**
 * A.3: the token's `iss` is `https://` plus a host of two or more dot-separated labels of lowercase `a-z`,
 * `0-9` and `-`, each of 1 to 63 characters, no label starting or ending with `-`, the last label starting
 * with a letter, the host at most 253 characters; nothing follows the host. So no IP address, no one-label
 * name, no port, path, query, fragment or trailing slash.
 */
export function isProviderIdentifier(iss: string): boolean {
  if (!iss.startsWith("https://")) return false;
  return isDomainName(iss.slice("https://".length));
}

// Step 3: the part of `sub` before its last `@` is `aauth:` followed by 1 to 255 characters of `A-Za-z0-9-_+.`.
const LOCAL = /^[A-Za-z0-9\-_+.]{1,255}$/;

// N16: the characters of a group identifier's path.
const GROUP_PATH = /^\/[A-Za-z0-9\-._~/]+$/;

/**
 * N16: "`https://`, then a host in the form A.3 gives for `iss`, then a path that begins with `/`
 * and has one or more further characters, all from `A-Za-z0-9-._~/`, with no segment equal to `.` or `..`;
 * no port, user information, query or fragment. ... It is compared as a string and is never parsed as a URL
 * or normalised". No URL parser is used: the string is split at the first `/` after the host. By the
 * letter of the sentence an empty segment is allowed (`//`, a trailing `/`).
 */
export function isGroupIdentifierForm(id: string): boolean {
  if (!id.startsWith("https://")) return false;
  const slash = id.indexOf("/", "https://".length);
  if (slash < 0) return false;
  if (!isProviderIdentifier(id.slice(0, slash))) return false; // the host form of A.3; so no port, no user information
  const path = id.slice(slash);
  if (!GROUP_PATH.test(path)) return false; // so no query, fragment, percent-encoding or other character
  return !path.split("/").some((segment) => segment === "." || segment === "..");
}

function byteLength(s: string): number {
  return Buffer.byteLength(s, "utf8");
}

/**
 * A.3: "select the one key whose `kid` and `alg` equal the token's; if none or more than one matches, the token
 * is invalid (none matching is a `kid` miss for N7's one refresh); a key without `alg` never matches".
 * This selects; it never tries one key after another.
 */
function selectKey(keys: readonly JsonObject[], kid: string, alg: string): JsonObject | "kid-miss" | "no-single-key" {
  // A key source of the caller's own may hand over anything; what is not a parsed object is not a key.
  const matching = keys.filter((k) => isObject(k) && k.get("kid") === kid && k.get("alg") === alg);
  if (matching.length === 0) return "kid-miss";
  return matching.length === 1 ? matching[0]! : "no-single-key";
}

export async function verify(
  bundleBytes: Uint8Array | string,
  relyingParty: RelyingParty,
  policy: Policy,
  deps: Dependencies,
): Promise<Verdict> {
  const names = deps.names ?? WIRE_NAMES;
  const skew = policy.skewSeconds ?? 60;
  const maxTokenLifetime = policy.maxTokenLifetimeSeconds ?? 24 * 60 * 60;
  const maxActLifetime = policy.maxActLifetimeSeconds ?? 5 * 60;
  const actAlgs = new Set<string>(policy.actAlgs ?? APPENDIX_B_ALGS);
  const tokenAlgs = new Set<string>(policy.tokenAlgs ?? APPENDIX_B_ALGS);

  // The recipient identifier of step 7: the agent identifier, or the origin if it has none; never a group.
  const recipient = relyingParty.agentId ?? relyingParty.origin;
  if (recipient === undefined) {
    throw new TypeError("the relying party needs an agent identifier or an origin");
  }
  const ownIdentifiers = new Set<string>();
  if (relyingParty.agentId !== undefined) ownIdentifiers.add(relyingParty.agentId);
  if (relyingParty.origin !== undefined) ownIdentifiers.add(relyingParty.origin);
  for (const g of relyingParty.groupIds ?? []) {
    if (isGroupIdentifierForm(g)) ownIdentifiers.add(g); // N16: no other form counts as a group identifier
  }

  // The clock is read once; every comparison, every evaluator and `verified_at` use this reading.
  // A clock that fails, or answers something that is not a finite number, leaves the check without a time.
  // A check that cannot be completed is invalid; it does not throw .
  let now: number;
  try {
    now = deps.now();
  } catch {
    return invalid("clock.error");
  }
  if (typeof now !== "number" || !Number.isFinite(now)) return invalid("clock.error");

  // ---- Step 1. Parse (A.2). ----
  const maxBundleBytes = policy.maxBundleBytes ?? 262144;
  if ((typeof bundleBytes === "string" ? Buffer.byteLength(bundleBytes, "utf8") : bundleBytes.length) > maxBundleBytes) {
    return invalid("step1.bundle-too-large");
  }
  const bundleText = typeof bundleBytes === "string" ? bundleBytes : decodeUtf8(bundleBytes);
  if (bundleText === null) return invalid("step1.bundle-utf8");
  let bundle: Json;
  try {
    bundle = parseStrictJson(bundleText);
  } catch {
    return invalid("step1.bundle-json");
  }
  if (!isObject(bundle)) return invalid("step1.bundle-not-object");
  const actText = bundle.get(names.actMember);
  const tokenText = bundle.get(names.tokenMember);
  if (typeof actText !== "string") return invalid("step1.act-member");
  if (typeof tokenText !== "string") return invalid("step1.token-member");
  const proofsValue = bundle.get(names.proofsMember);
  let proofs: string[] = [];
  if (proofsValue !== undefined) {
    // A.2: absent means an empty list; if present it is an array of strings.
    if (!Array.isArray(proofsValue)) return invalid("step1.proofs-member");
    for (const p of proofsValue) {
      if (typeof p !== "string") return invalid("step1.proofs-member");
    }
    proofs = proofsValue as string[];
    if (proofs.length > (policy.maxProofs ?? 32)) return invalid("step1.too-many-proofs");
  }
  const actParsed = parseCompactJws(actText);
  if (!actParsed.ok) return invalid("step1.act-jws");
  const tokenParsed = parseCompactJws(tokenText);
  if (!tokenParsed.ok) return invalid("step1.token-jws");
  const act = actParsed.jws;
  const token = tokenParsed.jws;

  const actHeader = checkActHeader(act.header, names, actAlgs);
  if (!actHeader.ok) return invalid("step1.act-header");

  // N17 (A.2: "`ascription` per N17"): "a JSON object with exactly the two members `domain` and `type`, both
  // strings. `domain` is the ascription domain, in the form A.3 gives for the host of a provider ... `type` is
  // one type name of A.5. An act without the claim, with another value, or with a type the relying party does
  // not implement or accept is invalid; no other type is tried and nothing is guessed."
  const ascriptionClaim = act.payload.get("ascription");
  if (!isObject(ascriptionClaim) || ascriptionClaim.size !== 2) return invalid("step1.ascription-claim");
  const ascription = ascriptionClaim.get("domain");
  const type = ascriptionClaim.get("type");
  if (typeof ascription !== "string" || typeof type !== "string") return invalid("step1.ascription-claim");
  if (!isDomainName(ascription)) return invalid("step1.ascription-domain");
  if (type !== names.typeAauth) return invalid("step1.ascription-type");
  // A.2: "`thread` and `in_reply_to`, if present, are each a string that is the unpadded base64url
  // encoding of 32 bytes (43 characters); any other value is invalid", in its one spelling.
  for (const claim of [names.threadClaim, names.replyClaim]) {
    if (!act.payload.has(claim)) continue;
    const d = act.payload.get(claim);
    if (typeof d !== "string" || d.length !== SHA256_BASE64URL_LENGTH || !isBase64url(d)) return invalid("step1.conversation-claim");
  }

  // ---- Step 2, offline part. Agent token per A.3: everything that needs no key. ----
  const tokenHeader = checkTokenHeader(token.header, tokenAlgs);
  if (!tokenHeader.ok) return invalid("step2.token-header");
  if (token.payload.get("dwk") !== AGENT_TOKEN_DWK) return invalid("step2.dwk");
  const provider = token.payload.get("iss");
  if (typeof provider !== "string" || !isProviderIdentifier(provider)) return invalid("step2.iss");
  const sub = token.payload.get("sub");
  if (typeof sub !== "string") return invalid("step2.sub");
  const cnf = token.payload.get("cnf");
  const cnfJwk = isObject(cnf) ? cnf.get("jwk") : undefined;
  if (!isObject(cnfJwk)) return invalid("step2.cnf");
  // A.3: the agent's key has no member named `d` or `priv`, whatever its `kty`.
  if (cnfJwk.has("d") || cnfJwk.has("priv")) return invalid("step2.cnf-private");
  const cnfAlg = cnfJwk.get("alg");
  if (!isImplementedAlg(cnfAlg)) return invalid("step2.cnf-alg");
  const actKey = checkPublicJwk(cnfJwk, cnfAlg);
  if (!actKey.ok) return invalid("step2.cnf-key");
  // The part of the signature check that needs no key (lengths; for Ed25519, S < L and R decodes).
  if (!precheckSignature(token, tokenHeader.alg).ok) return invalid("step2.token-signature-form");
  const tokenIat = token.payload.get("iat");
  const tokenExp = token.payload.get("exp");
  if (typeof tokenIat !== "number" || typeof tokenExp !== "number") return invalid("step2.times");
  if (!(tokenIat <= now + skew)) return invalid("step2.iat");
  if (!(now < tokenExp)) return invalid("step2.exp");
  if (!(tokenIat < tokenExp)) return invalid("step2.exp-not-after-iat"); // A.3: `iat` < `exp`
  if (!(tokenExp - tokenIat <= maxTokenLifetime)) return invalid("step2.lifetime");
  // A.3: "`nbf`, if present, is a JSON number and `nbf` <= now + skew, and anything else makes the
  // token invalid".
  if (token.payload.has("nbf")) {
    const tokenNbf = token.payload.get("nbf");
    if (typeof tokenNbf !== "number") return invalid("step2.nbf-type");
    if (!(tokenNbf <= now + skew)) return invalid("step2.nbf");
  }
  // A.3: "A token with `aud` is invalid unless `aud` is a string equal to one of the relying party's
  // own identifiers, or an array of strings one of which is; any other `aud` value makes the token invalid."
  // The own identifiers are those of section 3 and step 5, group identifiers included. "No other claim of it
  // is read".
  if (token.payload.has("aud")) {
    const tokenAud = token.payload.get("aud");
    const audiences = typeof tokenAud === "string" ? [tokenAud] : Array.isArray(tokenAud) ? tokenAud : null;
    if (audiences === null || !audiences.every((a) => typeof a === "string")) return invalid("step2.aud-type");
    if (!audiences.some((a) => ownIdentifiers.has(a as string))) return invalid("step2.aud");
  }
  // The provider's domain is read from the word (N18): for AAuth, the host of `iss`.
  const providerDomain = provider.slice("https://".length);
  // N18: "The mark is a string that byte-equals the act's `ascription.domain`; any other value is invalid";
  // "an act whose word has no mark is invalid".
  if (!token.payload.has(names.markClaim)) return invalid("step2.mark-missing");
  if (token.payload.get(names.markClaim) !== ascription) return invalid("step2.mark");
  // N7, N8: policy on the ascription domain, the provider and the type, by exact string, before any fetch.
  if (
    policy.accept !== undefined &&
    !policy.accept.some(
      (e) =>
        (e.ascription === undefined || e.ascription === ascription) &&
        (e.provider === undefined || e.provider === providerDomain) &&
        (e.type === undefined || e.type === type),
    )
  ) {
    return invalid("step2.policy");
  }
  // N19, offline for both domains (N7): no fetch from a host whose last label is `invalid`, `test` or
  // `localhost`; "an act for which such a fetch would be needed is invalid, so such a name is usable only
  // where the pin that replaces that fetch is held."
  const ascriptionPinned = deps.ascriptions.pinned(ascription);
  const keysPinned = deps.keys.pinned?.(provider) === true;
  if (isNeverFetchedHost(ascription) && !ascriptionPinned) return invalid("step2.never-fetched-ascription");
  if (isNeverFetchedHost(providerDomain) && !keysPinned) return invalid("step2.never-fetched-provider");
  // Section 4: "A provider and type pinned with an empty list of keys has no keys: an act whose word names them
  // is invalid before any fetch (N7)." Asking a pinned source fetches nothing.
  if (keysPinned) {
    let pinnedSet: KeySet | null = null;
    try {
      pinnedSet = await deps.keys.get(provider);
    } catch {
      return invalid("step2.key-source-error");
    }
    if (pinnedSet.ok && Array.isArray(pinnedSet.keys) && pinnedSet.keys.length === 0) return invalid("step2.pinned-no-keys");
  }

  // ---- Step 3. Bind. ----
  const agent = act.payload.get("iss");
  if (typeof agent !== "string" || agent !== sub) return invalid("step3.iss-sub");
  const at = sub.lastIndexOf("@");
  if (at < 0) return invalid("step3.no-at");
  const before = sub.slice(0, at);
  if (!before.startsWith(AGENT_ID_SCHEME)) return invalid("step3.scheme");
  if (!LOCAL.test(before.slice(AGENT_ID_SCHEME.length))) return invalid("step3.local");
  if (sub.slice(at + 1) !== providerDomain) return invalid("step3.host");

  // ---- Step 4, offline part: the act's `alg` equals `cnf.jwk.alg`. ----
  if (actHeader.alg !== cnfAlg) return invalid("step4.alg");
  if (!precheckSignature(act, actHeader.alg).ok) return invalid("step4.signature-form");

  // ---- Step 5. Audience and freshness. ----
  const aud = act.payload.get("aud");
  if (typeof aud !== "string") return invalid("step5.aud-type"); // an array is invalid
  if (!ownIdentifiers.has(aud)) return invalid("step5.aud"); // exact string; never normalised
  const iat = act.payload.get("iat");
  const exp = act.payload.get("exp");
  if (typeof iat !== "number" || typeof exp !== "number") return invalid("step5.times");
  if (!(iat <= now + skew)) return invalid("step5.iat");
  if (!(now < exp)) return invalid("step5.exp");
  if (!(iat < exp)) return invalid("step5.exp-not-after-iat"); // step 5: `iat` < `exp`
  if (!(exp - iat <= maxActLifetime)) return invalid("step5.lifetime");
  // Step 5: "The act's times are not compared with the token's. An act's `nbf`, if any, is an
  // application claim and is not checked."
  const jti = act.payload.get("jti");
  // Section 3: a string of 1 to 128 UTF-8 bytes.
  if (typeof jti !== "string" || byteLength(jti) < 1 || byteLength(jti) > 128) return invalid("step5.jti");
  let nonce: string | undefined;
  if (policy.requireNonce === true) {
    const n = act.payload.get(names.nonceClaim);
    if (n === undefined) return invalid("step5.nonce-missing");
    // Step 5: "a required `nonce` is a string, a nonce it issued for acts and has not consumed."
    if (typeof n !== "string") return invalid("step5.nonce-type");
    // "Issued for acts" is the store's to know: `nonceIsLive` answers for nonces issued for acts only
    // (src/store.ts). A read, and only an early exit: the store decides again, atomically, in step 7.
    let live: boolean;
    try {
      live = await deps.store.nonceIsLive(n);
    } catch {
      return invalid("step5.store-error");
    }
    if (live !== true) return invalid("step5.nonce");
    nonce = n;
  }

  // ---- Step 6. Listed proofs present. ----
  const listed = new Set<string>();
  const proofsClaim = act.payload.get(names.proofsClaim);
  if (proofsClaim !== undefined) {
    // A.2: an array of strings, each the unpadded base64url SHA-256 of one proof (43 characters).
    if (!Array.isArray(proofsClaim)) return invalid("step6.claim-type");
    const present = new Set(proofs.map(proofDigest));
    for (const d of proofsClaim) {
      if (typeof d !== "string" || d.length !== SHA256_BASE64URL_LENGTH || !isBase64url(d)) {
        return invalid("step6.claim-type");
      }
      if (!present.has(d)) return invalid("step6.listed-proof-missing");
      listed.add(d);
    }
  }

  // ---- Step 2, N19: the ascription domain names the provider with the type, by its file or by an
  // ascription pin. N7: this comes before the provider's key file, and the key file is fetched "only once
  // N19 is met for the act". "The one retry per check is a single refresh of the document its trigger
  // concerns": the file of N19 for a type or provider that a cached copy does not name. ----
  let retryUsed = false;
  const askAscription = async (how: "get" | "refresh"): Promise<AscriptionAnswer | null> => {
    try {
      return await deps.ascriptions[how](ascription);
    } catch {
      return null;
    }
  };
  const names19 = (a: AscriptionAnswer): boolean =>
    a.ok && Array.isArray(a.entries) && a.entries.some((e) => e !== null && typeof e === "object" && e.type === type && e.provider === providerDomain);
  let said = await askAscription("get");
  if (said === null) return invalid("step2.ascription-source-error");
  if (!said.ok) return invalid("step2.ascription-file");
  if (!names19(said) && said.cached) {
    retryUsed = true;
    const again = await askAscription("refresh");
    if (again === null) return invalid("step2.ascription-source-error");
    // N7: "A failed fetch or refresh leaves every cached document of the chain usable"; the cached copy did
    // not name the pair, so the act stays invalid either way.
    if (again.ok) said = again;
  }
  if (!names19(said)) return invalid("step2.ascription-no-entry");

  // ---- Step 2, with keys: the token's signature. This is the first point at which keys are asked for. ----
  const checkToken = async (set: KeySet): Promise<"ok" | "kid-miss" | "equation-failed" | "invalid" | "key-private"> => {
    if (!set.ok || !Array.isArray(set.keys)) return "invalid";
    const jwk = selectKey(set.keys, tokenHeader.kid, tokenHeader.alg);
    if (jwk === "kid-miss") return "kid-miss";
    if (jwk === "no-single-key") return "invalid";
    // A.3: the provider's key that the token selects, fetched or pinned, has no member named `d` or `priv`,
    // whatever its `kty`. Only the selected key is looked at. The refusal is final: it is neither a `kid`
    // miss nor a failed signature, so N7's one refresh is not spent on it.
    if (jwk.has("d") || jwk.has("priv")) return "key-private";
    const key = checkPublicJwk(jwk, tokenHeader.alg); // kty/crv match alg; the row's key checks
    if (!key.ok) return "invalid";
    return (await verifyEquation(token, key.key)) ? "ok" : "equation-failed";
  };
  // A key source of the caller's own may throw . Then there are no keys: the check
  // cannot be completed, which is invalid; it does not throw, and nothing else is asked.
  const ask = async (how: "get" | "refresh"): Promise<KeySet | null> => {
    try {
      return await deps.keys[how](provider);
    } catch {
      return null;
    }
  };
  const firstSet = await ask("get");
  if (firstSet === null) return invalid("step2.key-source-error");
  let tokenOutcome = await checkToken(firstSet);
  // N7: the one retry is a single refresh of the same issuer's key set, on a `kid` miss or a signature
  // failure under a cached key. A.3: no key with the token's `kid` and `alg` is a `kid` miss, also when
  // another key carries that `kid`. Never another token, key, identifier or scheme. A signature that no key
  // could cure was refused above, before any key was asked for, so it cannot spend the refresh.
  // One retry per check: a check that already refreshed the file of N19 does not refresh the keys as well.
  const mayRefresh = !retryUsed && (tokenOutcome === "kid-miss" || (tokenOutcome === "equation-failed" && firstSet.ok && firstSet.cached));
  if (mayRefresh) {
    const refreshed = await ask("refresh");
    if (refreshed === null) return invalid("step2.key-source-error");
    tokenOutcome = await checkToken(refreshed);
  }
  if (tokenOutcome !== "ok") return invalid(`step2.token-${tokenOutcome}`);

  // ---- Step 4. The act's signature verifies under `cnf.jwk`. ----
  if (!(await verifyEquation(act, actKey.key))) return invalid("step4.signature");

  // The facts about each proof are gathered here, before the commit, so that an evaluator that fails cannot
  // do so after the `jti` is spent. Nothing is written by this; the record is still built last (step 8).
  const actDigest = createHash("sha256").update(act.signingInput).digest("base64url");
  const count = await countProofs(
    proofs,
    listed,
    deps.proofEvaluators ?? [],
    { agent, provider: providerDomain, ascription, type, actKey: toPlain(cnfJwk), actDigest, actPayload: toPlain(act.payload), now, skew },
    names,
    actText,
    tokenText,
  );

  // ---- Step 7. Commit: one atomic step, decided by the store. A store that fails is not asked again:
  // the call may have committed, so the act is spent and the sender signs a new one. ----
  let committed: boolean;
  try {
    committed = await deps.store.commit({
      replayKey: [recipient, providerDomain, type, agent, jti],
      keepUntil: exp + skew,
      now,
      ...(nonce === undefined ? {} : { nonce }),
    });
  } catch {
    return invalid("step7.store-error");
  }
  if (committed !== true) return invalid("step7.replay-or-nonce");

  // ---- Step 8. Record. ----
  return {
    valid: true,
    record: {
      act_digest: actDigest,
      agent,
      provider: providerDomain,
      ascription,
      type,
      delegators: count.delegators,
      ...(act.payload.has(names.threadClaim) ? { thread: act.payload.get(names.threadClaim) as string } : {}),
      ...(act.payload.has(names.replyClaim) ? { in_reply_to: act.payload.get(names.replyClaim) as string } : {}),
      verified_at: now,
    },
    diagnostics: count.diagnostics,
  };
}
