// Appendix B: the accepted signature algorithms and their acceptance checks.
//
// Only the rows below are accepted; anything else is refused. The checks apply to acts (step 4) and to
// agent tokens (A.3). The ML-DSA rows are EXPERIMENTAL here. Hybrid acts are unsupported.
//
// Two further algorithms, SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s, are NOT rows of Appendix B. The
// specification lists them as pending registration, in informative text, and lets an implementation
// offer a pending name "as an experiment, off by default and outside conformance". That is what this file
// does. Their identifiers are those of draft-ietf-cose-sphincs-plus-12: DRAFT, PENDING
// REGISTRATION, not registered. They are EXPERIMENTAL and OFF BY DEFAULT: accepted only when the relying
// party's policy names them. Stateful hash-based schemes (LMS/HSS, XMSS) stay excluded.

import { createPublicKey, verify as nodeVerify, type webcrypto } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { decodeBase64url } from "./base64url.ts";
import type { CompactJws } from "./jws.ts";
import type { JsonObject } from "./strict_json.ts";

/**
 * The rows of Appendix B : `Ed25519` MUST support; `ES256` and the three ML-DSA rows
 * SHOULD support. Accepted when the policy names no algorithms.
 */
export const APPENDIX_B_ALGS = ["Ed25519", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
/** Draft identifiers, pending registration. Never accepted unless the policy names them. */
export const DRAFT_ALGS = ["SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s"] as const;
export const IMPLEMENTED_ALGS = [...APPENDIX_B_ALGS, ...DRAFT_ALGS] as const;
export type Alg = (typeof IMPLEMENTED_ALGS)[number];

export function isImplementedAlg(a: unknown): a is Alg {
  return typeof a === "string" && (IMPLEMENTED_ALGS as readonly string[]).includes(a);
}

/** A public key that passed its row's key checks. */
export type CheckedKey =
  | { readonly alg: "Ed25519"; readonly a: Uint8Array }
  | { readonly alg: "ES256"; readonly x: string; readonly y: string }
  | { readonly alg: MlDsaAlg | SlhDsaAlg; readonly pub: string };

export type MlDsaAlg = "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87";
export type SlhDsaAlg = (typeof DRAFT_ALGS)[number];

// draft-ietf-cose-sphincs-plus-12, sections 4 and 5: `pub` is PK.seed || PK.root, 32 bytes; the signature is
// 7856 bytes, for both parameter sets.
const SLH_DSA_SIZES = { pub: 32, sig: 7856 } as const;

function isSlhDsa(alg: Alg): alg is SlhDsaAlg {
  return (DRAFT_ALGS as readonly string[]).includes(alg);
}

// RFC 9964 lines 197-205 (FIPS 204 table 2): sizes in bytes.
const ML_DSA_SIZES: Readonly<Record<MlDsaAlg, { readonly pub: number; readonly sig: number }>> = {
  "ML-DSA-44": { pub: 1312, sig: 2420 },
  "ML-DSA-65": { pub: 1952, sig: 3309 },
  "ML-DSA-87": { pub: 2592, sig: 4627 },
};

function isMlDsa(alg: Alg): alg is MlDsaAlg {
  return Object.hasOwn(ML_DSA_SIZES, alg);
}

export type KeyCheck = { ok: true; key: CheckedKey } | { ok: false; why: string };

// The order of the prime-order subgroup of edwards25519 (RFC 8032 section 5.1).
const L = 2n ** 252n + 27742317777372353535851937790883648493n;

function littleEndianToBigInt(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]!);
  return n;
}

/** RFC 8032 section 5.1.3 decoding, strict: refuses y >= p, a missing square root, and x = 0 with sign bit 1. */
function decodePointStrict(bytes: Uint8Array) {
  try {
    return ed25519.Point.fromBytes(bytes, false);
  } catch {
    return null;
  }
}

/**
 * The key checks of a row. `jwk` is the key as it appears in the token's `cnf.jwk` or in the provider's key set.
 * `alg` is the algorithm the caller expects; the key's own `alg` member must be present and equal (L:2254).
 */
export function checkPublicJwk(jwk: JsonObject, alg: Alg): KeyCheck {
  const keyAlg = jwk.get("alg");
  if (typeof keyAlg !== "string") return { ok: false, why: "key has no alg" };
  if (keyAlg !== alg) return { ok: false, why: "key alg differs" };
  const kty = jwk.get("kty");
  const crv = jwk.get("crv");
  if (alg === "Ed25519") {
    if (kty !== "OKP" || crv !== "Ed25519") return { ok: false, why: "kty or crv does not match alg" };
    const x = jwk.get("x");
    const a = typeof x === "string" ? decodeBase64url(x) : null;
    if (a === null || a.length !== 32) return { ok: false, why: "x is not 32 bytes of base64url" };
    const point = decodePointStrict(a);
    if (point === null) return { ok: false, why: "A does not decode canonically" };
    if (point.isSmallOrder()) return { ok: false, why: "A is of small order" };
    return { ok: true, key: { alg, a } };
  }
  if (isMlDsa(alg)) {
    // Appendix B: `kty` `AKP`; the public key has the size of its parameter set.
    if (kty !== "AKP") return { ok: false, why: "kty does not match alg" };
    const pub = jwk.get("pub");
    const bytes = typeof pub === "string" ? decodeBase64url(pub) : null;
    if (bytes === null || bytes.length !== ML_DSA_SIZES[alg].pub) return { ok: false, why: "pub has the wrong size" };
    return { ok: true, key: { alg, pub: pub as string } };
  }
  if (isSlhDsa(alg)) {
    if (kty !== "AKP") return { ok: false, why: "kty does not match alg" };
    const pub = jwk.get("pub");
    const bytes = typeof pub === "string" ? decodeBase64url(pub) : null;
    if (bytes === null || bytes.length !== SLH_DSA_SIZES.pub) return { ok: false, why: "pub has the wrong size" };
    return { ok: true, key: { alg, pub: pub as string } };
  }
  // ES256
  if (kty !== "EC" || crv !== "P-256") return { ok: false, why: "kty or crv does not match alg" };
  const x = jwk.get("x");
  const y = jwk.get("y");
  if (typeof x !== "string" || typeof y !== "string") return { ok: false, why: "x or y missing" };
  const xb = decodeBase64url(x);
  const yb = decodeBase64url(y);
  if (xb === null || yb === null || xb.length !== 32 || yb.length !== 32) {
    return { ok: false, why: "x or y is not 32 bytes of base64url" };
  }
  return { ok: true, key: { alg, x, y } };
}

/** The answer to "is this key the act key?" (N11, N10). */
export type KeyComparison = "same" | "differs" | "not-shown-to-differ";

/**
 * The members a row of Appendix B reads in a key of that type, with their sizes in bytes. The two draft
 * identifiers are here too, so that an act key of the experiment can be compared; they are no rows.
 */
function membersOf(kty: string, set: string): Readonly<Record<string, number>> | null {
  if (kty === "OKP" && set === "Ed25519") return { x: 32 };
  if (kty === "EC" && set === "P-256") return { x: 32, y: 32 };
  if (kty === "AKP" && isImplementedAlg(set)) {
    if (isMlDsa(set)) return { pub: ML_DSA_SIZES[set].pub };
    if (isSlhDsa(set)) return { pub: SLH_DSA_SIZES.pub };
  }
  return null;
}

/** A key's type and parameter set: `kty` with `crv`, or for an `AKP` key `kty` with `alg`. */
function typeOf(k: unknown): { kty: string; set: unknown } | null {
  if (typeof k !== "object" || k === null) return null;
  const o = k as Record<string, unknown>;
  const kty = o["kty"];
  if (typeof kty !== "string") return null;
  return { kty, set: kty === "AKP" ? o["alg"] : o["crv"] };
}

/**
 * N11: "keys are compared as decoded public key bytes with their parameter set (Ed25519: the 32
 * bytes of `x`; ES256: `x` and `y`; ML-DSA: `alg` and `pub`), never as JWK text. A proof key that names
 * another key type than the act key, or the same type and another parameter set (`crv`; for `AKP`, `alg`),
 * differs from it. A proof key of the act key's type and parameter set that cannot be decoded is not shown to
 * differ, and the proof does not count."
 *
 * "A key given as a JWK cannot be decoded if a member that the list above names for it (`x`, `y` or `pub`)
 * is absent, is not a string, is not a base64url value (A.2), or does not have the length its parameter set
 * requires. A proof key that gives no key type, or that is of the act key's type and gives no parameter set,
 * is not shown to differ either."
 *
 * `key` is a key a proof was verified under, or a key a proof names (N10: "compared with the act key as
 * decoded public key bytes with their parameter set, as above"; only "same" names the act key). `actKey` is
 * the act key, which has passed its row's checks. Both are plain JWK-like objects. This is the one place
 * where two keys are compared.
 *
 * The reference's own reading, in the direction that counts nothing: a key that is not an object, or whose
 * `kty` is not a string, gives no key type; a `crv` (for `AKP`, an `alg`) that is not a string gives no
 * parameter set.
 */
export function compareWithActKey(key: unknown, actKey: unknown): KeyComparison {
  const act = typeOf(actKey);
  const members = act !== null && typeof act.set === "string" ? membersOf(act.kty, act.set) : null;
  if (act === null || members === null) return "not-shown-to-differ"; // not reached: the act key passed its row
  const other = typeOf(key);
  if (other === null) return "not-shown-to-differ";
  if (other.kty !== act.kty) return "differs";
  if (typeof other.set !== "string") return "not-shown-to-differ";
  if (other.set !== act.set) return "differs";
  let same = true;
  for (const [name, size] of Object.entries(members)) {
    const theirs = (key as Record<string, unknown>)[name];
    const ours = (actKey as Record<string, unknown>)[name];
    const tb = typeof theirs === "string" ? decodeBase64url(theirs) : null;
    const ob = typeof ours === "string" ? decodeBase64url(ours) : null;
    if (tb === null || tb.length !== size) return "not-shown-to-differ";
    if (ob === null || ob.length !== size) return "not-shown-to-differ"; // not reached, as above
    if (!Buffer.from(tb).equals(Buffer.from(ob))) same = false;
  }
  return same ? "same" : "differs";
}

export type SigCheck = { ok: true } | { ok: false; why: string };

/**
 * The signature checks that need no key: the length, and for Ed25519 `S` < L and the strict decoding of `R`.
 * They run before any key is fetched. A signature that fails here cannot be cured by another key, so such a
 * failure never triggers N7's refresh.
 */
export function precheckSignature(jws: CompactJws, alg: Alg): SigCheck {
  if (jws.header.get("alg") !== alg) return { ok: false, why: "header alg differs" };
  const sig = jws.signature;
  if (isMlDsa(alg)) {
    return sig.length === ML_DSA_SIZES[alg].sig ? { ok: true } : { ok: false, why: "signature has the wrong size" };
  }
  if (isSlhDsa(alg)) {
    return sig.length === SLH_DSA_SIZES.sig ? { ok: true } : { ok: false, why: "signature has the wrong size" };
  }
  if (sig.length !== 64) return { ok: false, why: "signature is not 64 bytes" };
  if (alg === "Ed25519") {
    // RFC 8032 section 5.1.7 step 1: S is an integer in the range 0 <= S < L.
    if (littleEndianToBigInt(sig.subarray(32)) >= L) return { ok: false, why: "S is not below L" };
    if (decodePointStrict(sig.subarray(0, 32)) === null) return { ok: false, why: "R does not decode canonically" };
  }
  return { ok: true };
}

/**
 * The verification equation, over the signing input exactly as received. The caller has run
 * `precheckSignature`. No JOSE library parses the header here: the reader in `jws.ts` is the only parser.
 */
export async function verifyEquation(jws: CompactJws, key: CheckedKey): Promise<boolean> {
  if (jws.header.get("alg") !== key.alg) return false;
  try {
    if (key.alg === "Ed25519") {
      // Cofactored, by the reference's own choice. `zip215: false` is passed because the library's default for Ed25519 is
      // true, and that default accepts non-canonical encodings and small-order keys.
      return ed25519.verify(jws.signature, jws.signingInput, key.a, { zip215: false });
    }
    if ("pub" in key && isSlhDsa(key.alg)) {
      // Pure SLH-DSA with the empty context (the draft, section 5): no `context` is passed. The WebCrypto of
      // this runtime has no SLH-DSA, so the runtime's own verify is used. The key is rebuilt from its named
      // members only.
      const slhKey = createPublicKey({ key: { kty: "AKP", alg: key.alg, pub: key.pub } as webcrypto.JsonWebKey, format: "jwk" });
      return nodeVerify(null, jws.signingInput, slhKey, jws.signature);
    }
    if ("pub" in key) {
      // Pure ML-DSA with the empty context (RFC 9964 lines 216-220): no `context` is passed, and the runtime
      // offers no pre-hash variant under these names. The key is rebuilt from its named members only.
      const mlKey = await crypto.subtle.importKey("jwk", { kty: "AKP", alg: key.alg, pub: key.pub } as webcrypto.JsonWebKey, { name: key.alg }, false, ["verify"]);
      return await crypto.subtle.verify({ name: key.alg }, mlKey, new Uint8Array(jws.signature), new Uint8Array(jws.signingInput));
    }
    // ES256: the key is rebuilt from its named members only.
    const cryptoKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: key.x, y: key.y },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, cryptoKey, new Uint8Array(jws.signature), new Uint8Array(jws.signingInput));
  } catch {
    return false;
  }
}

/** Both parts in one call, for callers that hold the key already. */
export async function verifyJwsSignature(jws: CompactJws, key: CheckedKey): Promise<SigCheck> {
  const pre = precheckSignature(jws, key.alg);
  if (!pre.ok) return pre;
  return (await verifyEquation(jws, key)) ? { ok: true } : { ok: false, why: "signature does not verify" };
}
