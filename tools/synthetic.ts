// Synthetic keys and signing helpers for tests and vectors.
//
// Every key here is derived from a label that is printed in the vectors. They are published and must never be
// used for anything else. Signatures made here are deterministic, so the vectors can be regenerated and compared.

import { createHash } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { p256 } from "@noble/curves/nist.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s, slh_dsa_shake_128s } from "@noble/post-quantum/slh-dsa.js";

export function seedOf(label: string): Uint8Array {
  return new Uint8Array(createHash("sha256").update(label, "utf8").digest());
}

export const b64u = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");
export const b64uJson = (value: unknown): string => Buffer.from(JSON.stringify(value), "utf8").toString("base64url");

const ML_DSA = { "ML-DSA-44": ml_dsa44, "ML-DSA-65": ml_dsa65, "ML-DSA-87": ml_dsa87 } as const;
export type MlDsaName = keyof typeof ML_DSA;

// Draft identifiers (draft-ietf-cose-sphincs-plus-12), pending registration.
const SLH_DSA = { "SLH-DSA-SHA2-128s": slh_dsa_sha2_128s, "SLH-DSA-SHAKE-128s": slh_dsa_shake_128s } as const;
export type SlhDsaName = keyof typeof SLH_DSA;
const isSlh = (alg: string): alg is SlhDsaName => Object.hasOwn(SLH_DSA, alg);

export interface SyntheticKey {
  readonly label: string;
  readonly alg: "Ed25519" | "ES256" | MlDsaName | SlhDsaName;
  readonly secret: Uint8Array;
  /** The public JWK, with its `alg` member, as the pinned AAuth draft requires. */
  readonly jwk: Record<string, string>;
}

export function ed25519Key(label: string): SyntheticKey {
  const secret = seedOf(label);
  const pub = ed25519.getPublicKey(secret);
  return { label, alg: "Ed25519", secret, jwk: { kty: "OKP", crv: "Ed25519", x: b64u(pub), alg: "Ed25519" } };
}

export function es256Key(label: string): SyntheticKey {
  const secret = seedOf(label);
  const pub = p256.getPublicKey(secret, false); // 0x04 || X || Y
  return {
    label,
    alg: "ES256",
    secret,
    jwk: { kty: "EC", crv: "P-256", x: b64u(pub.subarray(1, 33)), y: b64u(pub.subarray(33, 65)), alg: "ES256" },
  };
}

/** An ML-DSA key: the label's hash is the 32-byte seed (the `priv` of RFC 9964, never written to a vector). */
export function mlDsaKey(label: string, alg: MlDsaName): SyntheticKey {
  const seed = seedOf(label);
  const { publicKey, secretKey } = ML_DSA[alg].keygen(seed);
  return { label, alg, secret: secretKey, jwk: { kty: "AKP", alg, pub: b64u(publicKey) } };
}

/** ML-DSA signatures for negative cases: a non-empty context, and the pre-hash variant (HashML-DSA). */
export function mlDsaSignWithContext(key: SyntheticKey, message: Uint8Array, context: Uint8Array): Uint8Array {
  return ML_DSA[key.alg as MlDsaName].sign(message, key.secret, { extraEntropy: false, context });
}
export function mlDsaSignPrehashed(key: SyntheticKey, message: Uint8Array): Uint8Array {
  return ML_DSA[key.alg as MlDsaName].prehash(sha512).sign(message, key.secret, { extraEntropy: false });
}

/** An SLH-DSA key: SHA-384 of the label is the 48-byte key generation seed (SK.seed || SK.prf || PK.seed). */
export function slhDsaKey(label: string, alg: SlhDsaName): SyntheticKey {
  const seed = new Uint8Array(createHash("sha384").update(label, "utf8").digest());
  const { publicKey, secretKey } = SLH_DSA[alg].keygen(seed);
  return { label, alg, secret: secretKey, jwk: { kty: "AKP", alg, pub: b64u(publicKey) } };
}

/** SLH-DSA signatures for negative cases: a non-empty context, and the pre-hash variant (HashSLH-DSA). */
export function slhDsaSignWithContext(key: SyntheticKey, message: Uint8Array, context: Uint8Array): Uint8Array {
  return SLH_DSA[key.alg as SlhDsaName].sign(message, key.secret, { extraEntropy: false, context });
}
export function slhDsaSignPrehashed(key: SyntheticKey, message: Uint8Array): Uint8Array {
  return SLH_DSA[key.alg as SlhDsaName].prehash(sha512).sign(message, key.secret, { extraEntropy: false });
}

// SLH-DSA signing is slow (about a second). Deterministic signatures are remembered within one run.
const slhMemo = new Map<string, Uint8Array>();

export function signBytes(key: SyntheticKey, message: Uint8Array): Uint8Array {
  if (key.alg === "Ed25519") return ed25519.sign(message, key.secret);
  if (isSlh(key.alg)) {
    // Deterministic SLH-DSA (FIPS 205 with no added randomness), pure, empty context.
    const id = `${key.alg}/${key.label}/${createHash("sha256").update(message).digest("hex")}`;
    let sig = slhMemo.get(id);
    if (sig === undefined) {
      sig = SLH_DSA[key.alg].sign(message, key.secret, { extraEntropy: false });
      slhMemo.set(id, sig);
    }
    return sig;
  }
  // Deterministic ML-DSA (FIPS 204 with no added randomness), pure, empty context.
  if (key.alg !== "ES256") return ML_DSA[key.alg].sign(message, key.secret, { extraEntropy: false });
  // RFC 6979 deterministic ECDSA over SHA-256; the output is r || s, as JWS wants it.
  return p256.sign(message, key.secret, { prehash: true, lowS: false });
}

/** Signs a compact JWS. `header` and `payload` are serialized with JSON.stringify, in the order given. */
export function signCompact(key: SyntheticKey, header: unknown, payload: unknown): string {
  return signCompactRaw(key, b64uJson(header), b64uJson(payload));
}

/** Signs already-encoded segments, for cases that need exact bytes (duplicate names, odd JSON). */
export function signCompactRaw(key: SyntheticKey, headerB64: string, payloadB64: string): string {
  const input = `${headerB64}.${payloadB64}`;
  return `${input}.${b64u(signBytes(key, new TextEncoder().encode(input)))}`;
}

// ---- Crafted Ed25519 values for negative cases (Appendix B, row Ed25519) ----

const ED_L = 2n ** 252n + 27742317777372353535851937790883648493n;
const ED_P = 2n ** 255n - 19n;

function leToBig(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]!);
  return n;
}

function bigToLe32(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

/** The identity point (0, 1), canonically encoded. */
export const ED_IDENTITY = bigToLe32(1n);
/** The identity point encoded with y = p + 1: not canonical (RFC 8032 section 5.1.3 refuses y >= p). */
export const ED_IDENTITY_NONCANONICAL = bigToLe32(ED_P + 1n);
/** x = 0 with the sign bit set: refused by RFC 8032 section 5.1.3 step 4. */
export const ED_IDENTITY_SIGN_BIT = (() => {
  const b = bigToLe32(1n);
  b[31] = 0x80;
  return b;
})();

/** Replaces S by S + L: the same signature to a verifier that does not check S < L. */
export function ed25519AddLToS(sig: Uint8Array): Uint8Array {
  const out = new Uint8Array(sig);
  out.set(bigToLe32(leToBig(sig.subarray(32)) + ED_L), 32);
  return out;
}

/**
 * A signature whose R is the identity point, written as `rBytes`. With r = 0 the equation needs S = k * a,
 * where k = SHA-512(R || A || M) is computed over the bytes of R as written. It is a correct signature for a
 * verifier that accepts that encoding of R.
 */
export function ed25519SignWithIdentityR(key: SyntheticKey, message: Uint8Array, rBytes: Uint8Array): Uint8Array {
  const { scalar, pointBytes } = ed25519.utils.getExtendedPublicKey(key.secret);
  const h = createHash("sha512").update(rBytes).update(pointBytes).update(message).digest();
  const k = leToBig(new Uint8Array(h)) % ED_L;
  const out = new Uint8Array(64);
  out.set(rBytes, 0);
  out.set(bigToLe32((k * scalar) % ED_L), 32);
  return out;
}

/**
 * A "signature" under a small-order key A: R = [S]B with S = 1. The cofactored equation holds for every
 * message, which is why Appendix B refuses such keys.
 */
export function ed25519ForgeUnderSmallOrderKey(): Uint8Array {
  const out = new Uint8Array(64);
  out.set(ed25519.Point.BASE.toBytes(), 0);
  out.set(bigToLe32(1n), 32);
  return out;
}

/** A point of large order written with y >= p, if one exists among y = p + 2 .. p + 18. */
export function ed25519NoncanonicalLargeOrderPoint(): Uint8Array {
  for (let d = 2n; d <= 18n; d++) {
    const bytes = bigToLe32(ED_P + d);
    try {
      const point = ed25519.Point.fromBytes(bytes, true);
      if (!point.isSmallOrder()) return bytes;
    } catch {
      // not on the curve
    }
  }
  throw new Error("no such point");
}
